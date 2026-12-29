#![allow(clippy::single_match)]

use std::io::Read;
use std::str::FromStr;

use super::*;

impl ElementReader for Shape {
    fn read<R: Read>(
        r: &mut EventReader<R>,
        attrs: &[OwnedAttribute],
    ) -> Result<Self, ReaderError> {
        let mut shape = Shape::new();
        if let Some(style) = read(attrs, "style") {
            shape = shape.style(style);
        }

        // Zeyt: the shape's whole subtree is read, whatever its element (`v:shape`, `v:rect`, `v:group`, …): it ends at
        // the end tag of the element it started at, and the paragraphs and tables of its text boxes are kept.
        let mut depth = 1usize;
        loop {
            let e = r.next_event();
            match e {
                Ok(XmlEvent::StartElement {
                    name, attributes, ..
                }) => {
                    if name.prefix.as_deref() == Some("w") {
                        match XMLElement::from_str(&name.local_name).unwrap() {
                            XMLElement::Paragraph => {
                                let p = Paragraph::read(r, &attributes)?;
                                shape.text_box.push(TextBoxContentChild::Paragraph(Box::new(p)));
                                continue;
                            }
                            XMLElement::Table => {
                                let t = Table::read(r, &attributes)?;
                                shape.text_box.push(TextBoxContentChild::Table(Box::new(t)));
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if let Ok(VXMLElement::ImageData) = VXMLElement::from_str(&name.local_name) {
                        if let Some(id) = read(&attributes, "id") {
                            shape = shape.image_data(id);
                        }
                    }
                    depth += 1;
                }
                Ok(XmlEvent::EndElement { .. }) => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(shape);
                    }
                }
                Err(_) => return Err(ReaderError::XMLReadError),
                _ => {}
            }
        }
    }
}
