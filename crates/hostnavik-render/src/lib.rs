//! HostNavik visual rendering pipeline:
//! CSS ComputedStyle -> Taffy (block/flex/grid) layout -> fontdue glyph
//! rasterization -> tiny-skia Pixmap -> PNG screenshot & native Rust PDF export.

use std::collections::HashMap;
use std::path::Path;

use fontdue::{Font, FontSettings};
use hostnavik_dom::css::{compute_styles_with_sheets, ComputedStyle, Display, FlexDir, Rgba};
use hostnavik_dom::{Document, NodeKind};
use serde::{Deserialize, Serialize};
use taffy::prelude::*;
use tiny_skia::{Color, FillRule, Paint, Pixmap, Rect, Transform};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutBox {
    pub node_id: usize,
    pub tag: String,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub text: Option<String>,
    pub font_size: f32,
    pub color: [u8; 4],
    pub background: Option<[u8; 4]>,
}

/// Compute layout boxes for a `Document` at the given viewport dimensions.
pub fn layout_document(doc: &Document, viewport_w: f32, viewport_h: f32) -> Vec<LayoutBox> {
    layout_document_with_sheets(doc, viewport_w, viewport_h, &[])
}

pub fn layout_document_with_sheets(
    doc: &Document,
    viewport_w: f32,
    viewport_h: f32,
    extra_sheets: &[String],
) -> Vec<LayoutBox> {
    let styles = compute_styles_with_sheets(doc, extra_sheets);
    let mut taffy: TaffyTree<usize> = TaffyTree::new();
    let mut dom_to_taffy: HashMap<usize, NodeId> = HashMap::new();

    let body_id = doc.find_tag("body").unwrap_or(doc.root);
    let root_taffy = build_taffy_subtree(doc, body_id, &styles, &mut taffy, &mut dom_to_taffy, 0);

    let avail = Size {
        width: AvailableSpace::Definite(viewport_w),
        height: AvailableSpace::Definite(viewport_h),
    };
    let _ = taffy.compute_layout(root_taffy, avail);

    let mut boxes = Vec::new();
    collect_boxes(
        doc,
        &styles,
        &taffy,
        root_taffy,
        0.0,
        0.0,
        &mut boxes,
    );
    boxes
}

fn direct_text(doc: &Document, id: usize) -> Option<String> {
    let mut parts = Vec::new();
    for &c in &doc.nodes[id].children {
        if let NodeKind::Text(t) = &doc.nodes[c].kind {
            let trimmed = t.split_whitespace().collect::<Vec<_>>().join(" ");
            if !trimmed.is_empty() {
                parts.push(trimmed);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn build_taffy_subtree(
    doc: &Document,
    dom_id: usize,
    styles: &HashMap<usize, ComputedStyle>,
    taffy: &mut TaffyTree<usize>,
    map: &mut HashMap<usize, NodeId>,
    depth: usize,
) -> NodeId {
    let cs = styles.get(&dom_id).cloned().unwrap_or_default();
    let mut child_nodes = Vec::new();
    if depth < 64 && cs.display != Display::None {
        for &c in &doc.nodes[dom_id].children {
            if let NodeKind::Element { .. } = &doc.nodes[c].kind {
                let child_cs = styles.get(&c).cloned().unwrap_or_default();
                if child_cs.display != Display::None {
                    child_nodes.push(build_taffy_subtree(doc, c, styles, taffy, map, depth + 1));
                }
            }
        }
    }

    let text_lines = direct_text(doc, dom_id)
        .map(|t| ((t.len() as f32 * (cs.font_size * 0.58)) / 760.0).ceil().max(1.0))
        .unwrap_or(0.0);
    let intrinsic_h = if text_lines > 0.0 {
        text_lines * (cs.font_size * 1.4) + cs.padding[0] + cs.padding[2]
    } else {
        0.0
    };

    let taffy_display = match cs.display {
        Display::None => taffy::Display::None,
        Display::Flex => taffy::Display::Flex,
        Display::Grid => taffy::Display::Grid,
        Display::Block | Display::Inline => taffy::Display::Flex,
    };

    let flex_dir = match cs.display {
        Display::Flex => match cs.flex_direction {
            FlexDir::Row => FlexDirection::Row,
            FlexDir::Column => FlexDirection::Column,
        },
        _ => FlexDirection::Column,
    };

    let style = Style {
        display: taffy_display,
        flex_direction: flex_dir,
        gap: Size {
            width: LengthPercentage::length(cs.gap),
            height: LengthPercentage::length(cs.gap),
        },
        margin: taffy::Rect {
            top: LengthPercentageAuto::length(cs.margin[0]),
            right: LengthPercentageAuto::length(cs.margin[1]),
            bottom: LengthPercentageAuto::length(cs.margin[2]),
            left: LengthPercentageAuto::length(cs.margin[3]),
        },
        padding: taffy::Rect {
            top: LengthPercentage::length(cs.padding[0]),
            right: LengthPercentage::length(cs.padding[1]),
            bottom: LengthPercentage::length(cs.padding[2]),
            left: LengthPercentage::length(cs.padding[3]),
        },
        size: Size {
            width: cs.width.map(Dimension::length).unwrap_or(Dimension::auto()),
            height: cs
                .height
                .map(Dimension::length)
                .unwrap_or_else(|| {
                    if intrinsic_h > 0.0 && child_nodes.is_empty() {
                        Dimension::length(intrinsic_h)
                    } else {
                        Dimension::auto()
                    }
                }),
        },
        min_size: Size {
            width: LengthPercentageAuto::auto(),
            height: if intrinsic_h > 0.0 {
                LengthPercentageAuto::length(intrinsic_h)
            } else {
                LengthPercentageAuto::auto()
            },
        },
        ..Default::default()
    };

    let node = taffy
        .new_with_children(style, &child_nodes)
        .expect("taffy node");
    let _ = taffy.set_node_context(node, Some(dom_id));
    map.insert(dom_id, node);
    node
}

fn collect_boxes(
    doc: &Document,
    styles: &HashMap<usize, ComputedStyle>,
    taffy: &TaffyTree<usize>,
    node: NodeId,
    offset_x: f32,
    offset_y: f32,
    out: &mut Vec<LayoutBox>,
) {
    let Ok(layout) = taffy.layout(node) else {
        return;
    };
    let x = offset_x + layout.location.x;
    let y = offset_y + layout.location.y;
    if let Some(&dom_id) = taffy.get_node_context(node) {
        let cs = styles.get(&dom_id).cloned().unwrap_or_default();
        if !cs.visibility_hidden && cs.opacity > 0.0 {
            let tag = doc.tag(dom_id).unwrap_or("node").to_string();
            out.push(LayoutBox {
                node_id: dom_id,
                tag,
                x,
                y,
                width: layout.size.width,
                height: layout.size.height,
                text: direct_text(doc, dom_id),
                font_size: cs.font_size,
                color: [cs.color.r, cs.color.g, cs.color.b, cs.color.a],
                background: cs.background_color.map(|c| [c.r, c.g, c.b, c.a]),
            });
        }
    }
    if let Ok(children) = taffy.children(node) {
        for c in children {
            collect_boxes(doc, styles, taffy, c, x, y, out);
        }
    }
}

fn load_system_font() -> Option<Font> {
    let candidates = [
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
    ];
    for p in candidates {
        if Path::new(p).is_file() {
            if let Ok(bytes) = std::fs::read(p) {
                if let Ok(font) = Font::from_bytes(bytes, FontSettings::default()) {
                    return Some(font);
                }
            }
        }
    }
    None
}

/// Paint a `Document` into a `tiny-skia::Pixmap` with real fontdue glyph rasterization.
pub fn paint_document(doc: &Document, width: u32, height: u32) -> Result<(Pixmap, Vec<LayoutBox>), String> {
    let mut pixmap = Pixmap::new(width, height).ok_or("invalid pixmap dimensions")?;
    pixmap.fill(Color::WHITE);

    let boxes = layout_document(doc, width as f32, height as f32);
    let font = load_system_font();

    for b in &boxes {
        if let Some([r, g, bl, a]) = b.background {
            if a > 0 && b.width > 0.0 && b.height > 0.0 {
                if let Some(rect) = Rect::from_xywh(b.x, b.y, b.width, b.height) {
                    let mut paint = Paint::default();
                    paint.set_color_rgba8(r, g, bl, a);
                    pixmap.fill_rect(rect, &paint, Transform::identity(), None);
                }
            }
        }

        if let Some(text) = &b.text {
            if let Some(ref f) = font {
                draw_text_fontdue(
                    &mut pixmap,
                    f,
                    text,
                    b.x + 4.0,
                    b.y + b.font_size,
                    b.width.max(100.0) - 8.0,
                    b.font_size,
                    Rgba {
                        r: b.color[0],
                        g: b.color[1],
                        b: b.color[2],
                        a: b.color[3],
                    },
                );
            } else {
                // Fallback visible text bar when running without system fonts
                if let Some(rect) = Rect::from_xywh(b.x + 4.0, b.y + 4.0, (text.len() as f32 * 6.0).min(b.width), b.font_size * 0.7) {
                    let mut paint = Paint::default();
                    paint.set_color_rgba8(b.color[0], b.color[1], b.color[2], b.color[3]);
                    pixmap.fill_rect(rect, &paint, Transform::identity(), None);
                }
            }
        }
    }

    // Touch FillRule so imports remain clean and usable for vector paths
    let _ = FillRule::Winding;
    Ok((pixmap, boxes))
}

#[allow(clippy::too_many_arguments)]
fn draw_text_fontdue(
    pixmap: &mut Pixmap,
    font: &Font,
    text: &str,
    start_x: f32,
    start_y: f32,
    max_width: f32,
    px: f32,
    color: Rgba,
) {
    let pw = pixmap.width() as i32;
    let ph = pixmap.height() as i32;
    let data = pixmap.data_mut();

    let mut cursor_x = start_x;
    let mut baseline_y = start_y;

    for ch in text.chars() {
        if cursor_x - start_x > max_width {
            cursor_x = start_x;
            baseline_y += px * 1.35;
        }
        let (metrics, bitmap) = font.rasterize(ch, px);
        let gx = cursor_x.round() as i32 + metrics.xmin;
        let gy = baseline_y.round() as i32 - metrics.height as i32 - metrics.ymin;

        for row in 0..metrics.height {
            let py = gy + row as i32;
            if py < 0 || py >= ph {
                continue;
            }
            for col in 0..metrics.width {
                let px_i = gx + col as i32;
                if px_i < 0 || px_i >= pw {
                    continue;
                }
                let cov = bitmap[row * metrics.width + col] as u32;
                if cov == 0 {
                    continue;
                }
                let alpha = (cov * color.a as u32) / 255;
                let inv = 255 - alpha;
                let idx = ((py * pw + px_i) * 4) as usize;
                data[idx] = ((color.r as u32 * alpha + data[idx] as u32 * inv) / 255) as u8;
                data[idx + 1] = ((color.g as u32 * alpha + data[idx + 1] as u32 * inv) / 255) as u8;
                data[idx + 2] = ((color.b as u32 * alpha + data[idx + 2] as u32 * inv) / 255) as u8;
                data[idx + 3] = 255;
            }
        }
        cursor_x += metrics.advance_width;
    }
}

/// Encode rendered `Document` as PNG bytes.
pub fn render_to_png(doc: &Document, width: u32, height: u32) -> Result<Vec<u8>, String> {
    let (pixmap, _) = paint_document(doc, width, height)?;
    pixmap.encode_png().map_err(|e| format!("png encode failed: {e}"))
}

/// Pure-Rust PDF 1.4 document writer embedding the rendered document layout & text.
pub fn render_to_pdf(doc: &Document, width: u32, height: u32) -> Result<Vec<u8>, String> {
    let boxes = layout_document(doc, width as f32, height as f32);
    let mut stream = String::new();
    stream.push_str("BT\n/F1 12 Tf\n");

    let mut has_text = false;
    for b in &boxes {
        if let Some(ref text) = b.text {
            let escaped = text
                .replace('\\', "\\\\")
                .replace('(', "\\(")
                .replace(')', "\\)");
            let pdf_y = (height as f32 - b.y - b.font_size).max(12.0);
            let fs = b.font_size.clamp(8.0, 48.0);
            stream.push_str(&format!(
                "/F1 {fs:.1} Tf\n1 0 0 1 {:.1} {pdf_y:.1} Tm\n({escaped}) Tj\n",
                b.x + 12.0
            ));
            has_text = true;
        }
    }
    if !has_text {
        stream.push_str("1 0 0 1 20 760 Tm\n(HostNavik Rendered Document) Tj\n");
    }
    stream.push_str("ET\n");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = vec![0usize];

    let objects = vec![
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
        format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
            stream.len(),
            stream
        ),
    ];

    for obj in &objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }

    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}
