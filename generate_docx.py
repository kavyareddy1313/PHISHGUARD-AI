import re
import os
import zipfile
from xml.sax.saxutils import escape

def md_to_docx_xml(md_text):
    lines = md_text.splitlines()
    body_xml = []
    
    in_code_block = False
    code_lines = []
    in_table = False
    table_rows = []

    def flush_table():
        nonlocal in_table, table_rows
        if not table_rows:
            in_table = False
            return
        
        # Build table XML
        tbl_xml = ['<w:tbl>',
                   '<w:tblPr>',
                   '<w:tblW w:w="5000" w:type="pct"/>',
                   '<w:tblBorders>',
                   '<w:top w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
                   '<w:left w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
                   '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
                   '<w:right w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>',
                   '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
                   '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
                   '</w:tblBorders>',
                   '<w:tblCellMar><w:top w:w="120" w:type="dxa"/><w:left w:w="160" w:type="dxa"/><w:bottom w:w="120" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tblCellMar>',
                   '</w:tblPr>']
        
        for row_idx, row in enumerate(table_rows):
            tbl_xml.append('<w:tr>')
            is_header = (row_idx == 0)
            if is_header:
                tbl_xml.append('<w:trPr><w:tblHeader/></w:trPr>')
                
            for cell in row:
                tbl_xml.append('<w:tc>')
                cell_bg = '1E293B' if is_header else ('F8FAFC' if row_idx % 2 == 1 else 'FFFFFF')
                tbl_xml.append(f'<w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="{cell_bg}"/></w:tcPr>')
                
                # Parse formatting inside cell
                p_xml = build_paragraph_xml(cell.strip(), is_table_header=is_header)
                tbl_xml.append(p_xml)
                tbl_xml.append('</w:tc>')
            tbl_xml.append('</w:tr>')
            
        tbl_xml.append('</w:tbl>')
        body_xml.append("".join(tbl_xml))
        table_rows = []
        in_table = False

    def flush_code():
        nonlocal in_code_block, code_lines
        if not code_lines:
            in_code_block = False
            return
        
        for cline in code_lines:
            escaped = escape(cline)
            # preserve leading spaces
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="CodeBlock"/><w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/></w:pPr>'
                 f'<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="18"/><w:color w:val="0F172A"/></w:rPr>'
                 f'<w:t xml:space="preserve">{escaped}</w:t></w:r></w:p>')
            body_xml.append(p)
        code_lines = []
        in_code_block = False

    def parse_inline_runs(text, is_table_header=False):
        # Parses bold **text**, inline `code`, italic *text*
        runs = []
        # pattern matches **bold**, `code`, *italic*
        tokens = re.split(r'(\*\*.*?\*\*|`.*?`|\*.*?\*)', text)
        for token in tokens:
            if not token:
                continue
            if token.startswith('**') and token.endswith('**') and len(token) >= 4:
                content = escape(token[2:-2])
                runs.append(f'<w:r><w:rPr><w:b/><w:bCs/>'
                            f'{"<w:color w:val=\"FFFFFF\"/>" if is_table_header else ""}'
                            f'</w:rPr><w:t xml:space="preserve">{content}</w:t></w:r>')
            elif token.startswith('`') and token.endswith('`') and len(token) >= 2:
                content = escape(token[1:-1])
                runs.append(f'<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:shd w:val="clear" w:color="auto" w:fill="E2E8F0"/><w:sz w:val="19"/><w:color w:val="BE185D"/></w:rPr><w:t xml:space="preserve">{content}</w:t></w:r>')
            elif token.startswith('*') and token.endswith('*') and len(token) >= 2 and not token.startswith('**'):
                content = escape(token[1:-1])
                runs.append(f'<w:r><w:rPr><w:i/><w:iCs/>'
                            f'{"<w:color w:val=\"FFFFFF\"/>" if is_table_header else ""}'
                            f'</w:rPr><w:t xml:space="preserve">{content}</w:t></w:r>')
            else:
                content = escape(token)
                color_attr = '<w:color w:val="FFFFFF"/>' if is_table_header else ''
                runs.append(f'<w:r><w:rPr>{color_attr}</w:rPr><w:t xml:space="preserve">{content}</w:t></w:r>')
        return "".join(runs)

    def build_paragraph_xml(text, style=None, is_table_header=False):
        style_xml = f'<w:pStyle w:val="{style}"/>' if style else ''
        pr = f'<w:pPr>{style_xml}</w:pPr>' if style_xml else ''
        runs = parse_inline_runs(text, is_table_header=is_table_header)
        return f'<w:p>{pr}{runs}</w:p>'

    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        
        # Check code fence
        if stripped.startswith('```'):
            if in_code_block:
                flush_code()
            else:
                if in_table:
                    flush_table()
                in_code_block = True
                code_lines = []
            idx += 1
            continue
            
        if in_code_block:
            code_lines.append(raw_line)
            idx += 1
            continue

        # Page break markers in markdown
        if stripped == '---' or stripped == '***':
            if in_table:
                flush_table()
            # If separator, convert to a light divider or page break depending on context
            body_xml.append('<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="1" w:color="CBD5E1"/></w:pBdr></w:pPr></w:p>')
            idx += 1
            continue

        # Check table row
        if stripped.startswith('|') and stripped.endswith('|'):
            # Check if delimiter row e.g. |---|---|
            parts = [p.strip() for p in stripped[1:-1].split('|')]
            if all(re.match(r'^:?-+:?$', p) for p in parts if p):
                # delimiter row, skip
                idx += 1
                continue
            in_table = True
            table_rows.append(parts)
            idx += 1
            continue
        else:
            if in_table:
                flush_table()

        # Empty line
        if not stripped:
            # Subtle spacing
            body_xml.append('<w:p><w:pPr><w:spacing w:after="120"/></w:pPr></w:p>')
            idx += 1
            continue

        # Headings
        if stripped.startswith('# '):
            title_text = stripped[2:].strip()
            # If major chapter title, insert page break before it unless at start
            break_xml = '<w:r><w:br w:type="page"/></w:r>' if len(body_xml) > 10 else ''
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="Heading1"/><w:spacing w:before="360" w:after="160"/></w:pPr>'
                 f'{break_xml}'
                 f'{parse_inline_runs(title_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue
        elif stripped.startswith('## '):
            heading_text = stripped[3:].strip()
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="Heading2"/><w:spacing w:before="280" w:after="120"/></w:pPr>'
                 f'{parse_inline_runs(heading_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue
        elif stripped.startswith('### '):
            heading_text = stripped[4:].strip()
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="Heading3"/><w:spacing w:before="200" w:after="80"/></w:pPr>'
                 f'{parse_inline_runs(heading_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue
        elif stripped.startswith('#### '):
            heading_text = stripped[5:].strip()
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="Heading4"/><w:spacing w:before="160" w:after="60"/></w:pPr>'
                 f'{parse_inline_runs(heading_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue

        # Bullet list item
        if stripped.startswith('- ') or stripped.startswith('* '):
            bullet_text = stripped[2:].strip()
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="ListBullet"/><w:spacing w:after="60"/><w:ind w:left="360" w:hanging="240"/></w:pPr>'
                 f'<w:r><w:t xml:space="preserve">▪  </w:t></w:r>'
                 f'{parse_inline_runs(bullet_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue

        # Numbered list item
        num_match = re.match(r'^(\d+)\.\s+(.*)$', stripped)
        if num_match:
            num = num_match.group(1)
            item_text = num_match.group(2)
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="ListNumber"/><w:spacing w:after="60"/><w:ind w:left="360" w:hanging="240"/></w:pPr>'
                 f'<w:r><w:b/><w:t xml:space="preserve">{num}. </w:t></w:r>'
                 f'{parse_inline_runs(item_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue

        # Blockquote >
        if stripped.startswith('> '):
            quote_text = stripped[2:].strip()
            p = (f'<w:p>'
                 f'<w:pPr><w:pStyle w:val="Quote"/><w:spacing w:before="100" w:after="100"/><w:ind w:left="480" w:right="480"/><w:pBdr><w:left w:val="single" w:sz="18" w:space="8" w:color="0284C7"/></w:pBdr></w:pPr>'
                 f'{parse_inline_runs(quote_text)}</w:p>')
            body_xml.append(p)
            idx += 1
            continue

        # Normal paragraph
        p = (f'<w:p>'
             f'<w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr>'
             f'{parse_inline_runs(stripped)}</w:p>')
        body_xml.append(p)
        idx += 1

    if in_table:
        flush_table()
    if in_code_block:
        flush_code()

    # Section properties (Page Margins: 1 inch = 1440 dxa)
    sectPr = (
        '<w:sectPr>'
        '<w:pgSz w:w="12240" w:h="15840"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>'
        '<w:cols w:space="720"/>'
        '<w:docGrid w:linePitch="360"/>'
        '</w:sectPr>'
    )
    
    doc_content = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">\n<w:body>\n{"".join(body_xml)}\n{sectPr}\n</w:body>\n</w:document>'
    return doc_content

def build_styles_xml():
    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>
        <w:sz w:val="22"/>
        <w:szCs w:val="22"/>
        <w:color w:val="1E293B"/>
        <w:lang w:val="en-US"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:after="120" w:line="276" w:lineRule="auto"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>

  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:qFormat/>
  </w:style>

  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:next w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:keepNext/>
      <w:spacing w:before="360" w:after="160"/>
    </w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Calibri Light" w:hAnsi="Calibri Light"/>
      <w:b/>
      <w:bCs/>
      <w:color w:val="0F172A"/>
      <w:sz w:val="34"/>
      <w:szCs w:val="34"/>
    </w:rPr>
  </w:style>

  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:next w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:keepNext/>
      <w:spacing w:before="260" w:after="120"/>
    </w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Calibri Light" w:hAnsi="Calibri Light"/>
      <w:b/>
      <w:bCs/>
      <w:color w:val="1E3A8A"/>
      <w:sz w:val="28"/>
      <w:szCs w:val="28"/>
    </w:rPr>
  </w:style>

  <w:style w:type="paragraph" w:styleId="Heading3">
    <w:name w:val="heading 3"/>
    <w:basedOn w:val="Normal"/>
    <w:next w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:keepNext/>
      <w:spacing w:before="200" w:after="80"/>
    </w:pPr>
    <w:rPr>
      <w:b/>
      <w:bCs/>
      <w:color w:val="2563EB"/>
      <w:sz w:val="24"/>
      <w:szCs w:val="24"/>
    </w:rPr>
  </w:style>

  <w:style w:type="paragraph" w:styleId="CodeBlock">
    <w:name w:val="Code Block"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr>
      <w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>
      <w:ind w:left="360" w:right="360"/>
    </w:pPr>
    <w:rPr>
      <w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>
      <w:sz w:val="18"/>
      <w:szCs w:val="18"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
  </w:style>
</w:styles>'''

def build_content_types_xml():
    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>'''

def build_root_rels_xml():
    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>'''

def build_document_rels_xml():
    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>'''

def main():
    md_path = "CAPSTONE_PROJECT_REPORT.md"
    docx_path = "CAPSTONE_PROJECT_REPORT.docx"

    print(f"Reading markdown from {md_path}...")
    with open(md_path, "r", encoding="utf-8") as f:
        md_text = f.read()

    print("Generating Word OpenXML structure...")
    document_xml = md_to_docx_xml(md_text)
    styles_xml = build_styles_xml()
    content_types_xml = build_content_types_xml()
    root_rels_xml = build_root_rels_xml()
    doc_rels_xml = build_document_rels_xml()

    print(f"Packaging into valid DOCX archive: {docx_path}...")
    with zipfile.ZipFile(docx_path, 'w', compression=zipfile.ZIP_DEFLATED) as docx:
        docx.writestr('[Content_Types].xml', content_types_xml)
        docx.writestr('_rels/.rels', root_rels_xml)
        docx.writestr('word/_rels/document.xml.rels', doc_rels_xml)
        docx.writestr('word/styles.xml', styles_xml)
        docx.writestr('word/document.xml', document_xml)

    file_size = os.path.getsize(docx_path)
    print(f"Successfully generated: {docx_path} ({file_size / 1024:.2f} KB)")

if __name__ == "__main__":
    main()
