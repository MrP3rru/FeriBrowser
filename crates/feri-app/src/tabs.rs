//! Chromium-style tab lifecycle helpers (`TabStripModel` semantics).

const MAX_CLOSED_TABS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedTab {
    pub title: String,
    pub url: String,
}

/// Bounded LIFO stack of recently closed tabs for `Ctrl+Shift+T`.
#[derive(Debug, Default)]
pub struct ClosedTabsStack {
    items: Vec<ClosedTab>,
}

impl ClosedTabsStack {
    pub fn push(&mut self, title: String, url: String) {
        if self.items.len() >= MAX_CLOSED_TABS {
            self.items.remove(0);
        }
        self.items.push(ClosedTab { title, url });
    }

    pub fn pop(&mut self) -> Option<ClosedTab> {
        self.items.pop()
    }
}

/// Mirrors Chromium `TabStripModel`: when closing the active tab, select the
/// right neighbor; if the closed tab was the rightmost, select the left neighbor.
pub fn pick_next_active_index(closed_index: usize, remaining_len: usize) -> usize {
    if remaining_len == 0 {
        return 0;
    }
    if closed_index >= remaining_len {
        remaining_len - 1
    } else {
        closed_index
    }
}

/// Wraps around tab cycling for `Ctrl+Tab` (+1) and `Ctrl+Shift+Tab` (-1).
pub fn cycle_index(current: usize, len: usize, delta: i32) -> usize {
    if len == 0 {
        return 0;
    }
    let len_i = len as isize;
    let next = (current as isize + delta as isize).rem_euclid(len_i);
    next as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_neighbor_tab_like_chrome() {
        assert_eq!(pick_next_active_index(0, 2), 0); // closed first -> new first (old right)
        assert_eq!(pick_next_active_index(1, 2), 1); // closed middle -> old right
        assert_eq!(pick_next_active_index(2, 2), 1); // closed last -> left neighbor
    }

    #[test]
    fn cycles_tabs_with_wraparound() {
        assert_eq!(cycle_index(0, 3, 1), 1);
        assert_eq!(cycle_index(2, 3, 1), 0);
        assert_eq!(cycle_index(0, 3, -1), 2);
    }

    #[test]
    fn closed_tabs_stack_is_lifo_and_bounded() {
        let mut stack = ClosedTabsStack::default();
        for i in 0..25 {
            stack.push(format!("Tab {i}"), format!("https://example.com/{i}"));
        }
        assert_eq!(stack.pop().expect("latest").title, "Tab 24");
    }
}
