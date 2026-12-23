const PDFDocument = require('pdfkit');
const ExcelJS = require('exceljs');

// All three exporters work off the same envelope shape every
// reportQueries.js handler returns ({ label, range, generated_at, stats,
// columns, rows, note }), plus one field the export route adds that
// reportQueries.js doesn't know about: `exportedBy` (the requesting
// user's email, from req.user.email -- see routes/reports.js). One
// implementation per format, not one per report type, so adding a 6th
// report type later needs zero changes here.

// Escapes a value for a single CSV field: wraps in quotes and doubles any
// embedded quote whenever the value contains a comma, quote, or newline.
function csvField(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toCsv(report) {
  const lines = [];

  // Metadata and stats all use a consistent two-column "label, value"
  // layout -- CSV can't carry bold/color/border styling at all (that's
  // what the XLSX/PDF exports are for), so the best a plain-text format
  // can do is stay narrow and consistent rather than spreading a handful
  // of stats across wide side-by-side columns.
  lines.push(`Report,${csvField(report.label)}`);
  lines.push(`Period,${csvField(report.range.from)},${csvField(report.range.to)}`);
  lines.push(`Exported,${csvField(report.generated_at)}`);
  if (report.exportedBy) lines.push(`Exported by,${csvField(report.exportedBy)}`);
  if (report.note) lines.push(`Note,${csvField(report.note)}`);
  lines.push('');

  if (report.stats.length > 0) {
    lines.push('Summary');
    for (const stat of report.stats) {
      lines.push(`${csvField(stat.label)},${csvField(stat.value)}`);
    }
    lines.push('');
  }

  lines.push('Detail');
  lines.push(report.columns.map((c) => csvField(c.label)).join(','));
  for (const row of report.rows) {
    lines.push(report.columns.map((c) => csvField(row[c.key])).join(','));
  }

  return Buffer.from(lines.join('\n'), 'utf-8');
}

async function toXlsx(report) {
  const workbook = new ExcelJS.Workbook();
  // Excel caps sheet names at 31 characters and forbids * ? : \ / [ ]
  const sheet = workbook.addWorksheet(report.label.replace(/[*?:\\/[\]]/g, '-').slice(0, 31));

  sheet.addRow([report.label]).font = { bold: true, size: 14 };
  sheet.addRow([`Period: ${report.range.from} to ${report.range.to}`]);
  sheet.addRow([`Exported: ${report.generated_at}`]);
  if (report.exportedBy) sheet.addRow([`Exported by: ${report.exportedBy}`]);
  if (report.note) sheet.addRow([report.note]);
  sheet.addRow([]);

  if (report.stats.length > 0) {
    const statHeaderRow = sheet.addRow(report.stats.map((s) => s.label));
    statHeaderRow.font = { bold: true };
    sheet.addRow(report.stats.map((s) => s.value));
    sheet.addRow([]);
  }

  const headerRow = sheet.addRow(report.columns.map((c) => c.label));
  headerRow.font = { bold: true };
  for (const row of report.rows) {
    sheet.addRow(report.columns.map((c) => row[c.key]));
  }

  sheet.columns.forEach((col) => {
    col.width = 22;
  });

  return workbook.xlsx.writeBuffer();
}

// ---------------------------------------------------------------------
// PDF export -- built to read as an actual report document (letterhead,
// a bordered metadata table, page numbers, a footer with export
// provenance on every page), not a reproduction of the Reports page's
// on-screen stat tiles. Monochrome/gray palette deliberately, so it
// reads as a printed document rather than a screenshot of the app UI.
// ---------------------------------------------------------------------

const COLORS = {
  brand: '#111827', // near-black, used for rules/table headers
  title: '#111827',
  text: '#1f2937',
  sectionLabel: '#6b7280',
  border: '#d1d5db',
  zebra: '#f9fafb',
  footerText: '#9ca3af',
};

const PAGE_MARGIN = 50;

// "AEGIS DLP" letterhead + report title. Serif title (Times-Bold) against
// sans-serif body text (Helvetica) is a deliberate, ordinary print-report
// convention -- it also happens to visually distinguish this from the
// all-sans-serif web app.
function drawLetterhead(doc, report) {
  const width = doc.page.width - PAGE_MARGIN * 2;
  let y = PAGE_MARGIN;

  doc
    .fillColor(COLORS.brand)
    .font('Helvetica-Bold')
    .fontSize(9)
    .text('AEGIS DLP', PAGE_MARGIN, y, { characterSpacing: 1.5 });
  doc
    .fillColor(COLORS.sectionLabel)
    .font('Helvetica')
    .fontSize(8)
    .text('CONFIDENTIAL', PAGE_MARGIN, y, { width, align: 'right' });
  y += 18;
  doc.moveTo(PAGE_MARGIN, y).lineTo(PAGE_MARGIN + width, y).lineWidth(1).stroke(COLORS.brand);
  y += 18;

  doc.fillColor(COLORS.title).font('Times-Bold').fontSize(22).text(`${report.label} Report`, PAGE_MARGIN, y, { width });
  y += 30;
  doc
    .fillColor(COLORS.sectionLabel)
    .font('Helvetica')
    .fontSize(8.5)
    .text('ENDPOINT DLP · ACTIVITY REPORT', PAGE_MARGIN, y, { characterSpacing: 1 });
  y += 28;

  return y;
}

function sectionHeading(doc, text, y) {
  doc.fillColor(COLORS.title).font('Helvetica-Bold').fontSize(10).text(text.toUpperCase(), PAGE_MARGIN, y, {
    characterSpacing: 1,
  });
  y += 14;
  doc.moveTo(PAGE_MARGIN, y).lineTo(doc.page.width - PAGE_MARGIN, y).lineWidth(0.75).stroke(COLORS.border);
  return y + 10;
}

// A plain bordered label/value grid -- used for both the metadata block
// and the stats table, so the document has one consistent "fact table"
// visual language instead of one style for metadata and a different,
// louder style (colored cards) for stats.
function drawKeyValueTable(doc, rows, y, { labelWidth, valueAlign = 'left', valueBold = false } = {}) {
  const width = doc.page.width - PAGE_MARGIN * 2;
  const rowHeight = 20;
  const tableHeight = rowHeight * rows.length;

  doc.rect(PAGE_MARGIN, y, width, tableHeight).lineWidth(0.75).stroke(COLORS.border);
  rows.forEach(([label, value], i) => {
    const rowY = y + i * rowHeight;
    if (i > 0) {
      doc.moveTo(PAGE_MARGIN, rowY).lineTo(PAGE_MARGIN + width, rowY).lineWidth(0.5).stroke(COLORS.border);
    }
    doc.moveTo(PAGE_MARGIN + labelWidth, rowY).lineTo(PAGE_MARGIN + labelWidth, rowY + rowHeight).lineWidth(0.5).stroke(COLORS.border);
    doc
      .fillColor(COLORS.text)
      .font('Helvetica')
      .fontSize(8.5)
      .text(label, PAGE_MARGIN + 8, rowY + 6, { width: labelWidth - 16 });
    doc
      .fillColor(COLORS.text)
      .font(valueBold ? 'Helvetica-Bold' : 'Helvetica')
      .fontSize(8.5)
      .text(String(value), PAGE_MARGIN + labelWidth + 8, rowY + 6, {
        width: width - labelWidth - 16,
        align: valueAlign,
      });
  });

  return y + tableHeight + 22;
}

function drawMetadataTable(doc, report, y) {
  const rows = [
    ['Report type', report.label],
    ['Period', `${report.range.from.slice(0, 10)} to ${report.range.to.slice(0, 10)}`],
    ['Exported', `${report.generated_at.slice(0, 19).replace('T', ' ')} UTC`],
  ];
  if (report.exportedBy) rows.push(['Exported by', report.exportedBy]);
  return drawKeyValueTable(doc, rows, y, { labelWidth: 110 });
}

function drawStatsTable(doc, report, y) {
  if (report.stats.length === 0) return y;
  y = sectionHeading(doc, 'Summary', y);
  const width = doc.page.width - PAGE_MARGIN * 2;
  const rows = report.stats.map((s) => [s.label, s.value]);
  return drawKeyValueTable(doc, rows, y, { labelWidth: width - 100, valueAlign: 'right', valueBold: true });
}

// Footnote-style callout for the gap notes (e.g. "Clipboard is always
// 0..."). A left accent bar + italic gray text reads as a report
// disclaimer, not a web-app toast -- deliberately no colored fill.
function drawNote(doc, report, y) {
  if (!report.note) return y;
  const width = doc.page.width - PAGE_MARGIN * 2;
  const textWidth = width - 16;
  const textHeight = doc.font('Helvetica-Oblique').fontSize(8).heightOfString(report.note, { width: textWidth });
  const boxHeight = textHeight + 16;

  doc.rect(PAGE_MARGIN, y, 3, boxHeight).fill(COLORS.brand);
  doc
    .fillColor(COLORS.sectionLabel)
    .font('Helvetica-Oblique')
    .fontSize(8)
    .text(report.note, PAGE_MARGIN + 14, y + 8, { width: textWidth });

  return y + boxHeight + 22;
}

// Full-grid bordered table (horizontal AND vertical lines, unlike the
// first pass) with a dark header row, light zebra striping, and a
// right-aligned trailing numeric column. Repeats the header row on every
// new page so a table that spans pages is still readable mid-document.
function drawDetailTable(doc, report, startY) {
  if (report.columns.length === 0) return;

  const usableWidth = doc.page.width - PAGE_MARGIN * 2;
  const lastColNumeric = report.rows.every((r) => typeof r[report.columns[report.columns.length - 1].key] === 'number');
  let colWidths;
  if (report.columns.some((c) => c.weight)) {
    // Columns may carry a relative width (the compliance report's text columns).
    const totalWeight = report.columns.reduce((sum, c) => sum + (c.weight || 1), 0);
    colWidths = report.columns.map((c) => (usableWidth * (c.weight || 1)) / totalWeight);
  } else {
    const lastColWidth = report.columns.length > 1 && lastColNumeric ? 80 : usableWidth / report.columns.length;
    const otherColWidth =
      report.columns.length > 1 ? (usableWidth - lastColWidth) / (report.columns.length - 1) : usableWidth;
    colWidths = report.columns.map((_, i) => (i === report.columns.length - 1 ? lastColWidth : otherColWidth));
  }
  const colOffsets = [];
  colWidths.reduce((acc, w) => {
    colOffsets.push(acc);
    return acc + w;
  }, PAGE_MARGIN);

  const rowHeight = 20;
  const headerHeight = Math.max(22, ...report.columns.map((col, i) =>
    doc.font('Helvetica-Bold').fontSize(8.5).heightOfString(col.label, { width: colWidths[i] - 16 }) + 12));
  const bottomLimit = doc.page.height - PAGE_MARGIN - 24; // leave room for the footer

  let y = startY;
  let tableTop = startY;

  function drawVerticalLines(fromY, toY) {
    colOffsets.forEach((x) => {
      doc.moveTo(x, fromY).lineTo(x, toY).lineWidth(0.5).stroke(COLORS.border);
    });
    doc.moveTo(PAGE_MARGIN + usableWidth, fromY).lineTo(PAGE_MARGIN + usableWidth, toY).lineWidth(0.5).stroke(COLORS.border);
  }

  function drawHeaderRow() {
    doc.rect(PAGE_MARGIN, y, usableWidth, headerHeight).fill(COLORS.brand);
    report.columns.forEach((col, i) => {
      const isLast = i === report.columns.length - 1;
      doc
        .fillColor('#ffffff')
        .font('Helvetica-Bold')
        .fontSize(8.5)
        .text(col.label, colOffsets[i] + 8, y + 6, {
          width: colWidths[i] - 16,
          align: isLast && lastColNumeric ? 'right' : 'left',
        });
    });
    y += headerHeight;
  }

  // Rows grow to fit wrapped text (the compliance report has sentences in
  // its cells); short reports keep the fixed 20pt row.
  const cellHeight = (row) => Math.max(rowHeight, ...report.columns.map((col, i) =>
    doc.font('Helvetica').fontSize(8.5).heightOfString(String(row[col.key] ?? ''), { width: colWidths[i] - 16 }) + 10));

  // Never leave a header alone at the foot of a page.
  if (report.rows.length > 0 && y + headerHeight + cellHeight(report.rows[0]) > bottomLimit) {
    doc.addPage();
    y = PAGE_MARGIN;
    tableTop = y;
  }
  drawHeaderRow();

  report.rows.forEach((row, rowIndex) => {
    const thisHeight = cellHeight(row);
    if (y + thisHeight > bottomLimit) {
      drawVerticalLines(tableTop, y);
      doc.addPage();
      y = PAGE_MARGIN;
      tableTop = y;
      drawHeaderRow();
    }

    if (rowIndex % 2 === 1) {
      doc.rect(PAGE_MARGIN, y, usableWidth, thisHeight).fill(COLORS.zebra);
    }

    report.columns.forEach((col, i) => {
      const isLast = i === report.columns.length - 1;
      doc
        .fillColor(COLORS.text)
        .font('Helvetica')
        .fontSize(8.5)
        .text(String(row[col.key] ?? ''), colOffsets[i] + 8, y + 5, {
          width: colWidths[i] - 16,
          align: isLast && lastColNumeric ? 'right' : 'left',
        });
    });

    doc.moveTo(PAGE_MARGIN, y + thisHeight).lineTo(PAGE_MARGIN + usableWidth, y + thisHeight).lineWidth(0.5).stroke(COLORS.border);
    y += thisHeight;
  });

  drawVerticalLines(tableTop, y);
  doc.rect(PAGE_MARGIN, tableTop, usableWidth, y - tableTop).lineWidth(0.75).stroke(COLORS.border);
}

// Footer on every page: "Aegis DLP — Confidential · Exported by <email>"
// on the left, "Page X of Y" on the right. Written after all content is
// drawn (via bufferPages + switchToPage) since only then do we know the
// final page count -- deliberately present on EVERY page, not just the
// first, since a printed multi-page report can get separated, and each
// page should still be traceable to who exported it and when.
function drawFooters(doc, report) {
  const range = doc.bufferedPageRange();
  const total = range.count;

  for (let i = 0; i < total; i++) {
    doc.switchToPage(range.start + i);
    // The footer sits inside the bottom margin; without this pdfkit treats
    // each footer line as overflow and appends a blank page for it.
    doc.page.margins.bottom = 0;
    const footerY = doc.page.height - PAGE_MARGIN + 14;
    const width = doc.page.width - PAGE_MARGIN * 2;

    doc.moveTo(PAGE_MARGIN, footerY - 8).lineTo(doc.page.width - PAGE_MARGIN, footerY - 8).lineWidth(0.5).stroke(COLORS.border);

    const leftText = `Aegis DLP — Confidential${report.exportedBy ? `  ·  Exported by ${report.exportedBy}` : ''}`;
    doc.fillColor(COLORS.footerText).font('Helvetica').fontSize(7).text(leftText, PAGE_MARGIN, footerY, { width: width - 90 });
    doc.text(`Page ${i + 1} of ${total}`, PAGE_MARGIN + width - 90, footerY, { width: 90, align: 'right' });
  }
}

function toPdf(report) {
  return new Promise((resolve, reject) => {
    // Wide reports (the compliance mapping has six text columns) print landscape.
    const layout = report.columns.length > 4 ? 'landscape' : 'portrait';
    const doc = new PDFDocument({ margin: PAGE_MARGIN, size: 'A4', layout, bufferPages: true });
    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    let y = drawLetterhead(doc, report);
    y = drawMetadataTable(doc, report, y);
    y = drawNote(doc, report, y);
    y = drawStatsTable(doc, report, y);

    if (report.columns.length > 0) {
      y = sectionHeading(doc, 'Detail', y);
      drawDetailTable(doc, report, y);
    }

    drawFooters(doc, report);

    doc.end();
  });
}

const CONTENT_TYPES = {
  csv: 'text/csv',
  pdf: 'application/pdf',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
};

async function exportReport(report, format) {
  if (format === 'csv') return { buffer: toCsv(report), contentType: CONTENT_TYPES.csv };
  if (format === 'xlsx') return { buffer: await toXlsx(report), contentType: CONTENT_TYPES.xlsx };
  if (format === 'pdf') return { buffer: await toPdf(report), contentType: CONTENT_TYPES.pdf };
  throw Object.assign(new Error(`unknown export format: ${format}`), { status: 400 });
}

module.exports = { exportReport };