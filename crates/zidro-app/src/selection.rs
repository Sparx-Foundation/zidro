//! Multi-row selection the usual way: click selects one row, Ctrl (Cmd on
//! macOS) toggles a row, Shift extends from the last clicked row.

use std::collections::BTreeSet;

use eframe::egui::Modifiers;

#[derive(Default)]
pub struct Selection {
    rows: BTreeSet<u64>,
    /// Where a Shift-click range starts.
    anchor: Option<u64>,
    /// The row the keyboard acts on and moves from.
    cursor: Option<u64>,
    /// A plain click on a row of a multi-selection, and when: it narrows the
    /// selection to that row unless a double-click follows to act on all.
    pending: Option<(u64, f64)>,
}

/// How long a click waits for its second half before it counts as single.
const DOUBLE_CLICK_SECS: f64 = 0.3;

impl Selection {
    pub fn click(&mut self, row: u64, mods: Modifiers) {
        self.cursor = Some(row);
        match (mods.shift, self.anchor) {
            (true, Some(a)) => {
                if !mods.command {
                    self.rows.clear();
                }
                self.rows.extend(a.min(row)..=a.max(row));
            }
            _ if mods.command => {
                if !self.rows.remove(&row) {
                    self.rows.insert(row);
                }
                self.anchor = Some(row);
            }
            _ => {
                self.rows = BTreeSet::from([row]);
                self.anchor = Some(row);
            }
        }
    }

    /// A click at time `now` (seconds). A plain click inside a multi-selection
    /// waits: see [`Selection::tick`] and [`Selection::double_clicked`].
    pub fn press(&mut self, row: u64, mods: Modifiers, now: f64) {
        if mods.is_none() && self.rows.len() > 1 && self.rows.contains(&row) {
            self.cursor = Some(row);
            self.pending = Some((row, now));
        } else {
            self.pending = None;
            self.click(row, mods);
        }
    }

    /// A double-click keeps the selection, so it can act on all of it.
    pub fn double_clicked(&mut self) {
        self.pending = None;
    }

    /// Narrows a waiting click to its row once no double-click followed;
    /// returns whether a click is still waiting, so the caller repaints.
    pub fn tick(&mut self, now: f64) -> bool {
        if let Some((row, t)) = self.pending
            && now - t > DOUBLE_CLICK_SECS
        {
            self.pending = None;
            self.click(row, Modifiers::NONE);
        }
        self.pending.is_some()
    }

    /// Selects rows `0..n`.
    pub fn all(&mut self, n: u64) {
        self.rows = (0..n).collect();
    }

    pub fn contains(&self, row: u64) -> bool {
        self.rows.contains(&row)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn clear(&mut self) {
        self.pending = None;
        self.rows.clear();
        self.anchor = None;
        self.cursor = None;
    }

    /// The row the keyboard acts on: the last one clicked or moved to, if it
    /// is still selected, otherwise the first selected row.
    pub fn cursor(&self) -> Option<u64> {
        self.cursor.filter(|c| self.rows.contains(c)).or_else(|| self.rows.first().copied())
    }

    /// Arrow keys: moves the cursor `delta` rows within `0..n` and selects
    /// it; with `extend` (Shift) the selection reaches back to the anchor.
    pub fn step(&mut self, delta: i64, n: u64, extend: bool) -> Option<u64> {
        if n == 0 {
            return None;
        }
        let to = match self.cursor() {
            Some(c) => (c as i64 + delta).clamp(0, n as i64 - 1) as u64,
            None => 0,
        };
        match self.anchor {
            Some(a) if extend => self.rows = (a.min(to)..=a.max(to)).collect(),
            _ => {
                self.rows = BTreeSet::from([to]);
                self.anchor = Some(to);
            }
        }
        self.cursor = Some(to);
        Some(to)
    }

    /// Selected rows in order.
    pub fn rows(&self) -> impl Iterator<Item = u64> + '_ {
        self.rows.iter().copied()
    }

    /// The rows an action on `row` applies to: the whole selection if `row`
    /// is part of it, otherwise just `row`.
    pub fn targets(&self, row: u64) -> Vec<u64> {
        if self.contains(row) { self.rows().collect() } else { vec![row] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Modifiers = Modifiers::NONE;
    const CTRL: Modifiers = Modifiers::COMMAND;
    const SHIFT: Modifiers = Modifiers::SHIFT;

    #[test]
    fn clicks() {
        let mut s = Selection::default();
        s.click(3, PLAIN);
        s.click(6, SHIFT);
        assert_eq!(s.rows().collect::<Vec<_>>(), [3, 4, 5, 6]);
        s.click(1, SHIFT);
        assert_eq!(s.rows().collect::<Vec<_>>(), [1, 2, 3], "a range starts at the anchor");
        s.click(9, CTRL);
        s.click(2, CTRL);
        assert_eq!(s.rows().collect::<Vec<_>>(), [1, 3, 9]);
        assert_eq!(s.targets(9), [1, 3, 9]);
        assert_eq!(s.targets(5), [5]);
        s.click(7, PLAIN);
        assert_eq!(s.rows().collect::<Vec<_>>(), [7]);
    }

    #[test]
    fn click_in_selection() {
        let mut s = Selection::default();
        s.all(4);
        s.press(2, PLAIN, 10.0);
        assert_eq!(s.len(), 4, "waits for a possible double-click");
        assert_eq!(s.cursor(), Some(2));
        s.tick(10.1);
        assert_eq!(s.len(), 4);
        s.tick(11.0);
        assert_eq!(s.rows().collect::<Vec<_>>(), [2]);
        s.all(4);
        s.press(1, PLAIN, 20.0);
        s.double_clicked();
        s.tick(21.0);
        assert_eq!(s.len(), 4, "a double-click keeps the selection");
    }

    #[test]
    fn arrow_keys() {
        let mut s = Selection::default();
        assert_eq!(s.step(1, 5, false), Some(0), "the first press selects the first row");
        s.step(1, 5, false);
        s.step(1, 5, true);
        s.step(1, 5, true);
        assert_eq!(s.rows().collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(s.cursor(), Some(3));
        s.step(-1, 5, true);
        assert_eq!(s.rows().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(s.step(10, 5, false), Some(4), "stays in range");
        assert_eq!(s.rows().collect::<Vec<_>>(), [4]);
        assert_eq!(s.step(1, 0, false), None);
    }
}
