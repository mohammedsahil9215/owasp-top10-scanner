"""
Shared PDF report builder — used by both the Flask web app and the
Tkinter desktop app, so the report format stays identical either way.
"""

from fpdf import FPDF


def build_pdf(target, scan_time, risk, counts, findings):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "OWASP Top 10 Lite Scan Report", ln=True)

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 8, f"Target: {target}", ln=True)
    pdf.cell(0, 8, f"Scanned: {scan_time}", ln=True)
    pdf.cell(0, 8, f"Overall risk: {risk}", ln=True)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, f"Findings: {counts['High']} High, "
                   f"{counts['Medium']} Medium, "
                   f"{counts['Low']} Low, "
                   f"{counts['Info']} Info", ln=True)
    pdf.ln(4)

    for f in findings:
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(0, 6, f"[{f['severity']}] {f['title']}")
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, f"Category: {f['category']}")
        pdf.multi_cell(0, 5, f"Evidence: {f['evidence']}")
        pdf.ln(3)

    if not findings:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 8, "No findings from this scan's checks.", ln=True)

    return bytes(pdf.output(dest="S"))
