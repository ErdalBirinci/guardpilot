//! Minimal, dependency-free PDF writer for GuardPilot reports.
//! Produces valid single- or multi-page A4 PDFs with built-in Helvetica text.

const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const MARGIN: f32 = 50.0;
const BODY_SIZE: f32 = 9.5;
const LINE_HEIGHT: f32 = 13.5;
const MAX_CHARS: usize = 98;

pub struct PdfSection {
    pub heading: String,
    pub lines: Vec<String>,
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201C}' | '\u{201D}' => '"',
            '\u{2013}' | '\u{2014}' => '-',
            '\u{2022}' => '-',
            '\u{00A0}' => ' ',
            c if c.is_ascii() => c,
            c if c.is_whitespace() => ' ',
            _ => '?',
        })
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

fn wrap(text: &str) -> Vec<String> {
    // Text is escaped exactly once, in Page::text, after wrapping.
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut current = String::new();
        for word in paragraph.split_whitespace() {
            if current.len() + word.len() + 1 > MAX_CHARS && !current.is_empty() {
                lines.push(current);
                current = String::new();
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
        if current.is_empty() {
            lines.push(String::new());
        } else {
            lines.push(current);
        }
    }
    lines
}

struct Page {
    ops: String,
    y: f32,
}

impl Page {
    fn new() -> Self {
        Self { ops: String::new(), y: PAGE_HEIGHT - MARGIN }
    }
    fn text(&mut self, text: &str, size: f32, bold: bool) {
        if self.y < MARGIN + 20.0 {
            return;
        }
        let font = if bold { "/F2" } else { "/F1" };
        self.ops.push_str(&format!(
            "BT {} {:.1} Tf 1 0 0 1 {:.1} {:.1} Tm ({}) Tj ET\n",
            font, size, MARGIN, self.y, sanitize(text)
        ));
        self.y -= LINE_HEIGHT + (size - BODY_SIZE).max(0.0) * 0.7;
    }
    fn space(&mut self, amount: f32) {
        self.y -= amount;
    }
}

pub fn render_pdf(title: &str, subtitle: &str, sections: &[PdfSection]) -> Vec<u8> {
    let mut pages: Vec<Page> = Vec::new();
    let mut page = Page::new();
    page.text(title, 19.0, true);
    for line in wrap(subtitle) {
        page.text(&line, 9.5, false);
    }
    page.space(8.0);
    page.ops.push_str(&format!("0.6 w {:.1} {:.1} m {:.1} {:.1} l S\n", MARGIN, page.y, PAGE_WIDTH - MARGIN, page.y));
    page.space(8.0);

    let start_new_page = |pages: &mut Vec<Page>, page: &mut Page| {
        let mut np = Page::new();
        np.text(title, 11.0, true);
        np.space(4.0);
        pages.push(std::mem::replace(page, np));
    };

    for section in sections {
        if page.y < MARGIN + 80.0 {
            start_new_page(&mut pages, &mut page);
        }
        page.space(4.0);
        page.text(&section.heading, 12.0, true);
        if section.lines.is_empty() {
            page.text("No records for this section.", BODY_SIZE, false);
        }
        for raw in &section.lines {
            for line in wrap(raw) {
                if page.y < MARGIN + 26.0 {
                    start_new_page(&mut pages, &mut page);
                }
                page.text(&line, BODY_SIZE, false);
            }
        }
        page.space(6.0);
    }
    pages.push(page);

    let page_count = pages.len();
    // Object layout: 1 catalog, 2 pages, 3 font regular, 4 font bold,
    // then for each page: page object and content stream object.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids: Vec<String> = (0..page_count).map(|i| format!("{} 0 R", 5 + i * 2)).collect();
    objects.push(format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), page_count).into_bytes());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_vec());

    for (i, p) in pages.iter().enumerate() {
        let content_id = 6 + i * 2;
        let page_obj = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
            PAGE_WIDTH, PAGE_HEIGHT, content_id
        );
        objects.push(page_obj.into_bytes());
        let mut content = String::new();
        content.push_str(&p.ops);
        content.push_str(&format!(
            "BT /F1 8 Tf 1 0 0 1 {:.1} 24 Tm (GuardPilot local security report  |  Page {} of {}  |  Generated from local records) Tj ET\n",
            MARGIN, i + 1, page_count
        ));
        let mut stream = format!("<< /Length {} >>\nstream\n", content.as_bytes().len()).into_bytes();
        stream.extend_from_slice(content.as_bytes());
        stream.extend_from_slice(b"endstream");
        objects.push(stream);
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = vec![0usize; objects.len() + 1];
    for (idx, obj) in objects.iter().enumerate() {
        let id = idx + 1;
        offsets[id] = out.len();
        out.extend_from_slice(format!("{} 0 obj\n", id).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for id in 1..=objects.len() {
        out.extend_from_slice(format!("{:010} 00000 n \n", offsets[id]).as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n", objects.len() + 1, xref_pos).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_is_structurally_complete() {
        let bytes = render_pdf("GuardPilot Test", "Generated for a unit test (with parentheses)", &[PdfSection { heading: "Alerts".into(), lines: vec!["1. Alert (test) with special chars: \\ /".into()] }]);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.ends_with("%%EOF\n"));
        assert!(text.contains("xref"));
        assert!(text.contains("/Count 1"));
        assert!(text.contains("startxref"));
        assert!(text.contains("\\(test\\)"));
    }

    #[test]
    fn long_report_paginates_and_xref_offsets_point_to_objects() {
        let lines: Vec<String> = (0..180).map(|i| format!("Line {i}: some report data that takes space on the page.")).collect();
        let sections = vec![PdfSection { heading: "Long section".into(), lines }];
        let bytes = render_pdf("Long Report", "Pagination test", &sections);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/Count 3") || text.contains("/Count 4"));
        let startxref = text.split("startxref\n").nth(1).unwrap().split('\n').next().unwrap().parse::<usize>().unwrap();
        assert_eq!(&bytes[startxref..startxref + 4], b"xref");
        // xref offsets are byte offsets into the raw file, so parse them as bytes.
        let xref = String::from_utf8_lossy(&bytes[startxref..]);
        for line in xref.lines().skip(3) {
            if line.starts_with("trailer") {
                break;
            }
            if line.len() >= 10 && line.ends_with("n ") {
                let off = line[..10].parse::<usize>().unwrap();
                let end = (off + 24).min(bytes.len());
                let tail = String::from_utf8_lossy(&bytes[off..end]);
                assert!(tail.contains(" 0 obj\n"), "xref offset {off} must point to an object header, got {tail:?}");
            }
        }
    }
}
