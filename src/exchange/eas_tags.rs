//! ActiveSync tag numbers from the public MS-ASWBXML code-page tables.
use super::wbxml::Tag;
pub(super) mod air {
    use super::Tag;
    pub const SYNC: Tag = Tag(0, 0x05);
    pub const RESPONSES: Tag = Tag(0, 0x06);
    pub const ADD: Tag = Tag(0, 0x07);
    pub const CHANGE: Tag = Tag(0, 0x08);
    pub const DELETE: Tag = Tag(0, 0x09);
    pub const FETCH: Tag = Tag(0, 0x0a);
    pub const KEY: Tag = Tag(0, 0x0b);
    pub const CLIENT_ID: Tag = Tag(0, 0x0c);
    pub const SERVER_ID: Tag = Tag(0, 0x0d);
    pub const STATUS: Tag = Tag(0, 0x0e);
    pub const COLLECTION: Tag = Tag(0, 0x0f);
    pub const CLASS: Tag = Tag(0, 0x10);
    pub const COLLECTION_ID: Tag = Tag(0, 0x12);
    pub const GET_CHANGES: Tag = Tag(0, 0x13);
    pub const MORE: Tag = Tag(0, 0x14);
    pub const WINDOW: Tag = Tag(0, 0x15);
    pub const COMMANDS: Tag = Tag(0, 0x16);
    pub const OPTIONS: Tag = Tag(0, 0x17);
    pub const FILTER: Tag = Tag(0, 0x18);
    pub const CONFLICT: Tag = Tag(0, 0x1b);
    pub const COLLECTIONS: Tag = Tag(0, 0x1c);
    pub const DATA: Tag = Tag(0, 0x1d);
    pub const DELETES_AS_MOVES: Tag = Tag(0, 0x1e);
    pub const MIME_SUPPORT: Tag = Tag(0, 0x22);
    pub const MIME_TRUNCATION: Tag = Tag(0, 0x23);
}
pub(super) mod folder {
    use super::Tag;
    pub const NAME: Tag = Tag(7, 0x07);
    pub const ID: Tag = Tag(7, 0x08);
    pub const PARENT: Tag = Tag(7, 0x09);
    pub const TYPE: Tag = Tag(7, 0x0a);
    pub const STATUS: Tag = Tag(7, 0x0c);
    pub const CHANGES: Tag = Tag(7, 0x0e);
    pub const ADD: Tag = Tag(7, 0x0f);
    pub const DELETE: Tag = Tag(7, 0x10);
    pub const UPDATE: Tag = Tag(7, 0x11);
    pub const KEY: Tag = Tag(7, 0x12);
    pub const CREATE: Tag = Tag(7, 0x13);
    pub const REMOVE: Tag = Tag(7, 0x14);
    pub const RENAME: Tag = Tag(7, 0x15);
    pub const SYNC: Tag = Tag(7, 0x16);
    pub const COUNT: Tag = Tag(7, 0x17);
}
pub(super) mod mail {
    use super::Tag;
    pub const RECEIVED: Tag = Tag(2, 0x0f);
    pub const DISPLAY_TO: Tag = Tag(2, 0x11);
    pub const IMPORTANCE: Tag = Tag(2, 0x12);
    pub const CLASS: Tag = Tag(2, 0x13);
    pub const SUBJECT: Tag = Tag(2, 0x14);
    pub const READ: Tag = Tag(2, 0x15);
    pub const TO: Tag = Tag(2, 0x16);
    pub const CC: Tag = Tag(2, 0x17);
    pub const FROM: Tag = Tag(2, 0x18);
    pub const REPLY_TO: Tag = Tag(2, 0x19);
    pub const CATEGORIES: Tag = Tag(2, 0x1b);
    pub const CATEGORY: Tag = Tag(2, 0x1c);
    pub const FLAG: Tag = Tag(2, 0x3a);
    pub const FLAG_STATUS: Tag = Tag(2, 0x3b);
}
pub(super) mod base {
    use super::Tag;
    pub const PREFERENCE: Tag = Tag(17, 0x05);
    pub const TYPE: Tag = Tag(17, 0x06);
    pub const TRUNCATION: Tag = Tag(17, 0x07);
    pub const ALL_OR_NONE: Tag = Tag(17, 0x08);
    pub const BODY: Tag = Tag(17, 0x0a);
    pub const DATA: Tag = Tag(17, 0x0b);
    pub const SIZE: Tag = Tag(17, 0x0c);
    pub const TRUNCATED: Tag = Tag(17, 0x0d);
    pub const ATTACHMENTS: Tag = Tag(17, 0x0e);
    pub const ATTACHMENT: Tag = Tag(17, 0x0f);
    pub const NAME: Tag = Tag(17, 0x10);
    pub const FILE: Tag = Tag(17, 0x11);
    pub const METHOD: Tag = Tag(17, 0x12);
    pub const CONTENT_ID: Tag = Tag(17, 0x13);
    pub const INLINE: Tag = Tag(17, 0x15);
    pub const PREVIEW: Tag = Tag(17, 0x18);
}
pub(super) mod compose {
    use super::Tag;
    pub const SEND: Tag = Tag(21, 0x05);
    pub const FORWARD: Tag = Tag(21, 0x06);
    pub const REPLY: Tag = Tag(21, 0x07);
    pub const SAVE_SENT: Tag = Tag(21, 0x08);
    pub const REPLACE: Tag = Tag(21, 0x09);
    pub const SOURCE: Tag = Tag(21, 0x0b);
    pub const FOLDER: Tag = Tag(21, 0x0c);
    pub const ITEM: Tag = Tag(21, 0x0d);
    pub const LONG_ID: Tag = Tag(21, 0x0e);
    pub const MIME: Tag = Tag(21, 0x10);
    pub const CLIENT_ID: Tag = Tag(21, 0x11);
    pub const STATUS: Tag = Tag(21, 0x12);
}
