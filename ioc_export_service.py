import requests
from datetime import datetime
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from io import BytesIO
from config import Config
from virustotal_enrichment_service import VirusTotalEnrichmentService


class IOCExportService:
    """Service to export IOCs from AlienVault OTX API to Excel format."""

    BASE_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"

    def __init__(self):
        self.api_key = Config.ALIENVAULT_API_KEY
        if not self.api_key:
            raise ValueError("ALIENVAULT_API_KEY is not configured")
        # Deterministic VirusTotal enrichment used to append detection stats.
        self.vt_enrichment = VirusTotalEnrichmentService()

    def fetch_iocs_for_date(self, date_str: str) -> list:
        """
        Fetch all IOCs updated on the specified date.

        Args:
            date_str: Date in format YYYY-MM-DD

        Returns:
            List of all pulses (with IOCs) for the specified date
        """
        all_pulses = []

        # Convert date string to ISO format with timezone
        modified_since = f"{date_str}T00:00:00+00:00"

        headers = {
            "X-OTX-API-KEY": self.api_key,
            "Accept": "application/json"
        }

        url = f"{self.BASE_URL}?modified_since={modified_since}"

        # Follow pagination
        while url:
            try:
                response = requests.get(url, headers=headers, timeout=30)
                response.raise_for_status()

                data = response.json()

                # Filter pulses to only include those modified on the exact date
                results = data.get('results', [])
                for pulse in results:
                    # Check if pulse was modified on the specified date
                    modified_date = pulse.get('modified', '')[:10]  # Get YYYY-MM-DD part
                    if modified_date == date_str:
                        all_pulses.append(pulse)

                # Get next page URL
                url = data.get('next')

            except requests.exceptions.RequestException as e:
                raise Exception(f"Error fetching IOCs from AlienVault: {str(e)}")

        return all_pulses
    
    def fetch_iocs_for_multiple_dates(self, date_list: list) -> list:
        """
        Fetch all IOCs updated across multiple specified dates.

        Args:
            date_list: List of date strings in format YYYY-MM-DD

        Returns:
            Combined list of all pulses for all dates specified
        """
        combined_pulses = []
        
        # Sort dates to ensure the oldest dates are processed first
        for date_str in sorted(date_list):
            pulses = self.fetch_iocs_for_date(date_str)
            combined_pulses.extend(pulses)
            
        return combined_pulses


    def generate_excel(self, pulses: list, date_str: str, include_vt: bool = True) -> BytesIO:
        """
        Generate an Excel file with IOCs from the pulses.

        Args:
            pulses: List of pulse objects from AlienVault API
            date_str: Date string for the filename
            include_vt: When True (default) each IOC row is enriched with
                VirusTotal detection stats and the four VT columns are added.
                When False the file contains only the AlienVault data collected
                before the enrichment step (no VT columns, no VT API calls).

        Returns:
            BytesIO object containing the Excel file
        """
        wb = Workbook()
        ws = wb.active
        ws.title = f"IOCs {date_str}"

        # Define header style
        header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")
        header_alignment = Alignment(horizontal="center", vertical="center")

        # Define headers. The VirusTotal columns are only present when the
        # export is enriched.
        headers = [
            "Pulse Name",
            "Author",
            "Modified Date",
            "Created Date",
            "Description",
            "IOC Type",
            "IOC Value",
            "IOC ID",
            "IOC Created",
            "Is Active",
            "Tags",
            "Targeted Countries",
            "Industries",
            "Malware Families",
            "References"
        ]
        if include_vt:
            headers += [
                "VT Malicious",
                "VT Suspicious",
                "VT Undetected",
                "VT Harmless"
            ]

        # Write headers
        for col_idx, header in enumerate(headers, start=1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        # Write data
        row_idx = 2
        for pulse in pulses:
            pulse_name = pulse.get('name', '')
            author = pulse.get('author_name', '')
            modified = pulse.get('modified', '')
            created = pulse.get('created', '')
            description = pulse.get('description', '')
            tags = ', '.join(pulse.get('tags', []))
            countries = ', '.join(pulse.get('targeted_countries', []))
            industries = ', '.join(pulse.get('industries', []))
            malware = ', '.join(pulse.get('malware_families', []))
            references = ', '.join(pulse.get('references', []))

            indicators = pulse.get('indicators', [])

            # If no indicators, still write pulse info
            if not indicators:
                ws.cell(row=row_idx, column=1, value=pulse_name)
                ws.cell(row=row_idx, column=2, value=author)
                ws.cell(row=row_idx, column=3, value=modified)
                ws.cell(row=row_idx, column=4, value=created)
                ws.cell(row=row_idx, column=5, value=description)
                ws.cell(row=row_idx, column=11, value=tags)
                ws.cell(row=row_idx, column=12, value=countries)
                ws.cell(row=row_idx, column=13, value=industries)
                ws.cell(row=row_idx, column=14, value=malware)
                ws.cell(row=row_idx, column=15, value=references)
                row_idx += 1
            else:
                # Write one row per IOC
                for indicator in indicators:
                    ioc_type = indicator.get('type', '')
                    ioc_value = indicator.get('indicator', '')

                    ws.cell(row=row_idx, column=1, value=pulse_name)
                    ws.cell(row=row_idx, column=2, value=author)
                    ws.cell(row=row_idx, column=3, value=modified)
                    ws.cell(row=row_idx, column=4, value=created)
                    ws.cell(row=row_idx, column=5, value=description)
                    ws.cell(row=row_idx, column=6, value=ioc_type)
                    ws.cell(row=row_idx, column=7, value=ioc_value)
                    ws.cell(row=row_idx, column=8, value=indicator.get('id', ''))
                    ws.cell(row=row_idx, column=9, value=indicator.get('created', ''))
                    ws.cell(row=row_idx, column=10, value='Yes' if indicator.get('is_active') else 'No')
                    ws.cell(row=row_idx, column=11, value=tags)
                    ws.cell(row=row_idx, column=12, value=countries)
                    ws.cell(row=row_idx, column=13, value=industries)
                    ws.cell(row=row_idx, column=14, value=malware)
                    ws.cell(row=row_idx, column=15, value=references)

                    # Enrich with VirusTotal detection stats. Any failure leaves
                    # the cells empty and never breaks the export. Skipped
                    # entirely for the AlienVault-only export.
                    if include_vt:
                        vt_stats = self.vt_enrichment.get_stats(ioc_type, ioc_value)
                        ws.cell(row=row_idx, column=16, value=vt_stats.get('malicious', ''))
                        ws.cell(row=row_idx, column=17, value=vt_stats.get('suspicious', ''))
                        ws.cell(row=row_idx, column=18, value=vt_stats.get('undetected', ''))
                        ws.cell(row=row_idx, column=19, value=vt_stats.get('harmless', ''))
                    row_idx += 1

        # Adjust column widths
        column_widths = {
            'A': 40,  # Pulse Name
            'B': 20,  # Author
            'C': 20,  # Modified Date
            'D': 20,  # Created Date
            'E': 60,  # Description
            'F': 15,  # IOC Type
            'G': 50,  # IOC Value
            'H': 15,  # IOC ID
            'I': 20,  # IOC Created
            'J': 12,  # Is Active
            'K': 30,  # Tags
            'L': 30,  # Targeted Countries
            'M': 30,  # Industries
            'N': 30,  # Malware Families
            'O': 50   # References
        }
        if include_vt:
            column_widths.update({
                'P': 14,  # VT Malicious
                'Q': 14,  # VT Suspicious
                'R': 14,  # VT Undetected
                'S': 14   # VT Harmless
            })

        for col, width in column_widths.items():
            ws.column_dimensions[col].width = width

        # Save to BytesIO
        excel_file = BytesIO()
        wb.save(excel_file)
        excel_file.seek(0)

        return excel_file
