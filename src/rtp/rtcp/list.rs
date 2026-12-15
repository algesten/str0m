use std::fmt;
use std::ops::Index;

/// Maximum number of items in a [`ReportList`].
const MAX_ITEMS: usize = 31;

/// List containing max 31 items.
///
/// Items are stored in a `Vec` sized to the list. An inline `[Option<T>; 31]`
/// made every RTCP value as large as its fullest possible list (~1 KB for
/// receiver reports, ~31 KB for SDES which nests two lists).
#[derive(Clone, PartialEq, Eq)]
pub struct ReportList<T>(Vec<T>);

impl<T> ReportList<T> {
    pub(crate) fn new() -> Self {
        ReportList::default()
    }

    /// Number of elements in the list.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn push(&mut self, v: T) {
        assert!(
            !self.is_full(),
            "ReportList holds at most {MAX_ITEMS} items"
        );
        self.0.push(v);
    }

    /// Get element at position.
    pub fn get(&self, i: usize) -> Option<&T> {
        self.0.get(i)
    }

    /// Iterator over the elements in the list.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.into_iter()
    }

    /// Tells if the list contains zero elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn lists_from_iter(iterator: impl IntoIterator<Item = T>) -> Vec<Self> {
        let mut result = vec![];
        let mut current = Self::default();

        for (i, item) in iterator.into_iter().enumerate() {
            if i % MAX_ITEMS == 0 && i != 0 {
                result.push(current);
                current = Self::default();
            }

            current.push(item);
        }

        if !current.is_empty() {
            result.push(current);
        }

        result
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len() == MAX_ITEMS
    }
}

impl<T: private::WordSized> ReportList<T> {
    pub(crate) fn append_all_possible(&mut self, other: &mut Self, mut words_left: usize) -> usize {
        let max = (MAX_ITEMS - self.len()).min(other.len());

        let mut moved = 0;
        while moved < max {
            let item_size = other.0[moved].word_size();

            if words_left < item_size {
                break;
            }

            words_left -= item_size;
            moved += 1;
        }

        self.0.extend(other.0.drain(..moved));

        moved
    }
}

pub(crate) mod private {
    pub trait WordSized {
        fn word_size(&self) -> usize;
    }
}

impl<T> Index<usize> for ReportList<T> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        &self.0[index]
    }
}

impl<T> Default for ReportList<T> {
    fn default() -> Self {
        ReportList(Vec::new())
    }
}

impl<'a, T> IntoIterator for &'a ReportList<T> {
    type Item = &'a T;
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        Iter(self.0.iter())
    }
}

impl<T> IntoIterator for ReportList<T> {
    type Item = T;
    type IntoIter = IterOwned<T>;

    fn into_iter(self) -> Self::IntoIter {
        IterOwned(self.0.into_iter())
    }
}

pub struct Iter<'a, T>(std::slice::Iter<'a, T>);

pub struct IterOwned<T>(std::vec::IntoIter<T>);

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<T> Iterator for IterOwned<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<T> From<T> for ReportList<T> {
    fn from(t: T) -> Self {
        ReportList(vec![t])
    }
}

impl<T: fmt::Debug> fmt::Debug for ReportList<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[")?;
        let len = self.len();
        for (i, s) in self.0.iter().enumerate() {
            if i == len - 1 {
                write!(f, "{s:?}")?;
            } else {
                write!(f, "{s:?},")?;
            }
        }
        write!(f, "]")
    }
}

#[cfg(test)]
mod test {
    use super::ReportList;
    use super::private::WordSized;

    #[derive(Debug, PartialEq, Eq)]
    struct Item(u32, usize);

    impl WordSized for Item {
        fn word_size(&self) -> usize {
            self.1
        }
    }

    #[test]
    fn test_lists_from_iter() {
        let lists = ReportList::lists_from_iter(0..66);

        assert_eq!(lists.len(), 3);
        assert_eq!(lists[0].len(), 31);
        assert_eq!(lists[1].len(), 31);
        assert_eq!(lists[2].len(), 4);
    }

    #[test]
    fn test_max_length_iter() {
        let list = {
            let mut list = ReportList::new();
            for i in 1..=31 {
                list.push(i);
            }

            list
        };
        let sum: u64 = list.iter().sum();

        assert_eq!(sum, 496);
    }

    #[test]
    fn test_max_length_into_iter() {
        let list = {
            let mut list = ReportList::new();
            for i in 1..=31 {
                list.push(i);
            }

            list
        };
        let sum: u64 = list.into_iter().sum();

        assert_eq!(sum, 496);
    }

    #[test]
    fn test_get_out_of_bounds() {
        let mut list = ReportList::new();
        assert_eq!(list.get(0), None);
        assert_eq!(list.get(31), None);
        list.push(7);
        assert_eq!(list.get(0), Some(&7));
        assert_eq!(list.get(1), None);
        assert_eq!(list.get(31), None);
    }

    #[test]
    fn test_append_all_possible_respects_words_and_cap() {
        let mut dst = ReportList::new();
        dst.push(Item(1, 2));
        let mut src = ReportList::new();
        src.push(Item(2, 3));
        src.push(Item(3, 4));
        src.push(Item(4, 2));

        let moved = dst.append_all_possible(&mut src, 7);
        assert_eq!(moved, 2);
        assert_eq!(dst.len(), 3);
        assert_eq!(dst[0], Item(1, 2));
        assert_eq!(dst[1], Item(2, 3));
        assert_eq!(dst[2], Item(3, 4));
        assert_eq!(src.len(), 1);
        assert_eq!(src[0], Item(4, 2));

        let mut full = ReportList::new();
        for i in 0..30 {
            full.push(Item(i, 1));
        }
        let mut extra = ReportList::new();
        extra.push(Item(100, 1));
        extra.push(Item(101, 1));
        assert_eq!(full.append_all_possible(&mut extra, 100), 1);
        assert!(full.is_full());
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0], Item(101, 1));
    }
}
