// SPDX-License-Identifier: Apache-2.0
//! 64 pictures that are easy to tell apart and to name aloud; 4 of them carry 24 bits. The same strings, in the same order,
//! on every client: a change here makes two phones show different emoji for the same keys.

#[rustfmt::skip]
pub(crate) const SET: [&str; 64] = [
    "🐶", "🐱", "🦊", "🐻", "🐼", "🐨", "🐯", "🦁",
    "🐮", "🐷", "🐸", "🐵", "🐔", "🐧", "🐦", "🦉",
    "🐴", "🦄", "🐝", "🦋", "🐢", "🐙", "🐬", "🐳",
    "🌵", "🌲", "🍀", "🌻", "🌙", "⭐️", "🔥", "❄️",
    "🌈", "☀️", "🍎", "🍋", "🍉", "🍇", "🍓", "🍒",
    "🍑", "🥕", "🌽", "🍄", "🎁", "🎈", "⚽️", "🏀",
    "🎸", "🎹", "🚀", "✈️", "🚲", "⛵️", "⏰", "💡",
    "🔑", "🔔", "📚", "✏️", "🎧", "📷", "⚓️", "🧲",
];
