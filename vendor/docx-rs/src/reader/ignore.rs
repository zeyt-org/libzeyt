use std::io::Read;
use std::str::FromStr;

use super::*;

pub(crate) fn ignore_element<R: Read>(el: XMLElement, ignore: XMLElement, r: &mut EventReader<R>) {
    if ignore == el {
        loop {
            let e = r.next_event();
            match e {
                Ok(XmlEvent::EndElement { name, .. }) => {
                    let e = XMLElement::from_str(&name.local_name).unwrap();
                    if e == ignore {
                        break;
                    }
                }
                // Zeyt: the part ended inside the element: its end tag never comes, and waiting for it would
                // spin for ever. The caller's next read gets the error.
                Ok(XmlEvent::EndDocument) => break,
                // Zeyt: an error inside the element is an error of the part, as in every other reader; it was
                // skipped here, and one that repeats (a part over a limit) was skipped for ever.
                Err(_) => {
                    r.fail();
                    break;
                }
                _ => {}
            }
        }
    }
}
