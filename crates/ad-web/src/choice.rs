//! Which files of a report can be picked for the Trash, and which exact files a
//! choice means. Pure: the caller says which files still exist. Every picked file
//! still gets its own plan, checks and journal in `ad-actions`.

use std::collections::{HashMap, HashSet};

use ad_model::{Duplicate, File, Finding, Report};

/// Files moved with one confirmation. The rest can follow in another round.
pub const MAX_FILES: usize = 500;

/// What became of a recorded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Here,
    Gone,
    /// The action rules never accept this place, such as a project folder.
    Protected,
    /// An earlier move of this file has no certain result.
    Unsure,
}

/// One file to show with a checkbox.
#[derive(Debug, Clone, PartialEq)]
pub struct Item<'a> {
    /// The form value: a finding, or a finding and a position in it. Never a path.
    pub key: String,
    pub file: &'a File,
    pub category: &'a str,
}

/// Copies with the same content.
#[derive(Debug, Clone, PartialEq)]
pub struct Group<'a> {
    pub copies: Vec<Item<'a>>,
    /// Position in `copies` of the one that stays unless the user picks it.
    pub keep: usize,
}

impl Group<'_> {
    /// Bytes of every copy but one.
    pub fn extra(&self) -> i64 {
        sum(self.extras().map(|item| item.file))
    }

    /// The copies that go with "delete all".
    pub fn extras(&self) -> impl Iterator<Item = &Item<'_>> {
        let copies = self.copies.iter().enumerate();
        copies
            .filter(|(at, _)| *at != self.keep)
            .map(|(_, item)| item)
    }
}

/// Everything a report offers, largest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Choices<'a> {
    pub junk: Vec<Item<'a>>,
    pub groups: Vec<Group<'a>>,
    /// Old files this tool leaves alone, such as protected or project files.
    pub protected: usize,
    /// Old files that stay because their other copies are gone since the scan.
    pub last: usize,
    /// Files to look at before anything else is tried with them.
    pub unsure: Vec<&'a str>,
}

/// One exact file to move and, for a duplicate, the copy that stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub finding: String,
    pub path: String,
    pub keep: String,
    pub size: i64,
}

pub(crate) fn sum<'a>(files: impl Iterator<Item = &'a File>) -> i64 {
    files.fold(0, |total, file| total.saturating_add(file.size.max(0)))
}

fn blocked(finding: &Finding) -> bool {
    finding
        .decision
        .as_ref()
        .is_some_and(|d| d.state == "BLOCKED")
}

/// The same for two spellings of one path, and for two names of one file.
fn same_file(file: &File) -> (&str, &str) {
    if file.identity.is_empty() {
        ("", &file.path)
    } else {
        (&file.device, &file.identity)
    }
}

fn duplicates(report: &Report) -> impl Iterator<Item = (&Finding, &Duplicate)> {
    let findings = report.results.iter().flat_map(|r| r.findings.iter());
    findings.filter_map(|f| Some((f, f.duplicate.as_ref()?)))
}

impl<'a> Choices<'a> {
    /// `state` looks at a recorded file as it is now.
    pub fn new(report: &'a Report, state: &dyn Fn(&File) -> State) -> Self {
        let mut out = Self::default();
        let (mut grouped, mut last, mut left_alone) =
            (HashSet::new(), HashSet::new(), HashSet::new());
        for (finding, duplicate) in duplicates(report) {
            let mut seen = HashSet::new();
            let members = duplicate.members.iter().enumerate();
            let members: Vec<_> = members
                .filter(|(_, file)| seen.insert(same_file(file)))
                .map(|(at, file)| (at, file, state(file)))
                .collect();
            if members.len() < 2 {
                continue;
            }
            let safe = |s: State| matches!(s, State::Here | State::Protected);
            let present: Vec<_> = members.iter().filter(|(_, _, s)| safe(*s)).collect();
            if let [(_, file, _)] = present.as_slice() {
                // Deleting the only copy that is left needs a fresh scan.
                last.insert(same_file(file));
                continue;
            }
            if blocked(finding) {
                left_alone.extend(present.iter().map(|(_, file, _)| same_file(file)));
                continue;
            }
            let copies: Vec<Item<'a>> = present
                .iter()
                .filter(|(_, _, s)| *s == State::Here)
                .map(|(at, file, _)| Item {
                    key: format!("{}.{at}", finding.id),
                    file,
                    category: "",
                })
                .collect();
            if copies.len() < 2 {
                continue;
            }
            grouped.extend(copies.iter().map(|item| same_file(item.file)));
            let suggested = duplicate
                .members
                .iter()
                .find(|file| file.path == duplicate.suggested_retain)
                .map(same_file);
            let keep = copies
                .iter()
                .position(|item| Some(same_file(item.file)) == suggested)
                .unwrap_or_default();
            out.groups.push(Group { copies, keep });
        }
        let mut seen = HashSet::new();
        for finding in report.results.iter().flat_map(|r| r.findings.iter()) {
            let Some(junk) = &finding.junk else { continue };
            let file = same_file(&junk.file);
            // A file with copies is offered once, with its copies.
            if grouped.contains(&file) || !seen.insert(file) {
                continue;
            }
            match state(&junk.file) {
                State::Gone => {}
                State::Unsure => out.unsure.push(&junk.file.path),
                _ if last.contains(&file) => out.last += 1,
                State::Here if !blocked(finding) && !left_alone.contains(&file) => {
                    out.junk.push(Item {
                        key: finding.id.clone(),
                        file: &junk.file,
                        category: &junk.category,
                    });
                }
                _ => out.protected += 1,
            }
        }
        for (_, duplicate) in duplicates(report) {
            for file in duplicate.members.iter() {
                if state(file) == State::Unsure && !out.unsure.contains(&file.path.as_str()) {
                    out.unsure.push(&file.path);
                }
            }
        }
        out.junk
            .sort_by_key(|item| std::cmp::Reverse(item.file.size));
        out.groups
            .sort_by_key(|group| std::cmp::Reverse(group.extra()));
        out
    }

    /// Picked files of the report that are not offered any more, for example because
    /// they are gone.
    pub fn not_offered(&self, report: &Report, picked: &[String]) -> Vec<String> {
        let copies = self.groups.iter().flat_map(|group| group.copies.iter());
        let offered: HashSet<&str> = self
            .junk
            .iter()
            .chain(copies)
            .map(|item| item.key.as_str())
            .collect();
        let mut recorded = HashMap::new();
        for finding in report.results.iter().flat_map(|r| r.findings.iter()) {
            if let Some(junk) = &finding.junk {
                recorded.insert(finding.id.clone(), &junk.file.path);
            }
            if let Some(duplicate) = &finding.duplicate {
                for (at, file) in duplicate.members.iter().enumerate() {
                    recorded.insert(format!("{}.{at}", finding.id), &file.path);
                }
            }
        }
        picked
            .iter()
            .filter(|key| !offered.contains(key.as_str()))
            .filter_map(|key| recorded.get(key.as_str()).map(|path| (*path).clone()))
            .collect()
    }

    /// Files and bytes that "delete all" means.
    pub fn all(&self) -> (usize, i64) {
        let targets = self.targets(None);
        let bytes = targets.iter().fold(0, |n: i64, t| n.saturating_add(t.size));
        (targets.len(), bytes)
    }

    /// The exact files to move: the picked keys, or with `None` all of them. One
    /// copy of every content always stays, even when all copies were picked.
    pub fn targets(&self, picked: Option<&[String]>) -> Vec<Target> {
        let picked: Option<HashSet<&str>> =
            picked.map(|keys| keys.iter().map(String::as_str).collect());
        let chosen = |item: &Item<'_>| {
            picked
                .as_ref()
                .is_none_or(|keys| keys.contains(item.key.as_str()))
        };
        let target = |item: &Item<'_>, keep: &str| Target {
            finding: item
                .key
                .split_once('.')
                .map_or(item.key.as_str(), |(finding, _)| finding)
                .to_owned(),
            path: item.file.path.clone(),
            keep: keep.to_owned(),
            size: item.file.size.max(0),
        };
        let junk = self.junk.iter().filter(|item| chosen(item));
        let mut out: Vec<Target> = junk.map(|item| target(item, "")).collect();
        for group in &self.groups {
            let wanted = |at: usize, item: &Item<'_>| match &picked {
                None => at != group.keep,
                Some(_) => chosen(item),
            };
            let first_left = || {
                let mut copies = group.copies.iter().enumerate();
                copies
                    .find(|(at, item)| !wanted(*at, item))
                    .map(|(at, _)| at)
            };
            let suggested = group.copies.get(group.keep);
            let stays = if suggested.is_some_and(|item| !wanted(group.keep, item)) {
                group.keep
            } else {
                first_left().unwrap_or(group.keep)
            };
            let Some(keep) = group.copies.get(stays) else {
                continue;
            };
            for (at, item) in group.copies.iter().enumerate() {
                if at != stays && wanted(at, item) {
                    out.push(target(item, &keep.file.path));
                }
            }
        }
        out.sort_by_key(|t| std::cmp::Reverse(t.size));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ad_model::{Decision, FeatureResult, Junk};

    fn gone(file: &File, path: &str) -> State {
        if file.path == path {
            State::Gone
        } else {
            State::Here
        }
    }

    fn file(path: &str, size: i64) -> File {
        File {
            path: path.into(),
            size,
            ..File::default()
        }
    }

    fn junk(id: &str, path: &str, size: i64) -> Finding {
        Finding {
            id: id.into(),
            junk: Some(Junk {
                file: file(path, size),
                ..Junk::default()
            }),
            ..Finding::default()
        }
    }

    fn group(id: &str, paths: &[&str], size: i64, keep: &str) -> Finding {
        Finding {
            id: id.into(),
            duplicate: Some(Duplicate {
                members: paths
                    .iter()
                    .map(|path| file(path, size))
                    .collect::<Vec<_>>()
                    .into(),
                suggested_retain: keep.into(),
                ..Duplicate::default()
            }),
            ..Finding::default()
        }
    }

    fn block(mut finding: Finding) -> Finding {
        finding.decision = Some(Decision {
            state: "BLOCKED".into(),
            ..Decision::default()
        });
        finding
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            results: vec![FeatureResult {
                findings: findings.into(),
                ..FeatureResult::default()
            }]
            .into(),
            ..Report::default()
        }
    }

    fn paths(targets: &[Target]) -> Vec<(&str, &str)> {
        targets
            .iter()
            .map(|t| (t.path.as_str(), t.keep.as_str()))
            .collect()
    }

    fn keys(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn one_copy_always_stays() {
        let report = report(vec![group("D-1", &["/a", "/b", "/c"], 5, "/b")]);
        let choices = Choices::new(&report, &|_| State::Here);
        assert_eq!(choices.all(), (2, 10));
        let pick = |picked: Option<&[String]>| choices.targets(picked);
        assert_eq!(paths(&pick(None)), [("/a", "/b"), ("/c", "/b")]);
        // Picking the suggested copy leaves another one.
        let one = pick(Some(&keys(&["D-1.1"])));
        assert_eq!(paths(&one), [("/b", "/a")]);
        assert_eq!(one[0].finding, "D-1");
        // Every copy picked: the suggested one stays anyway.
        let every = pick(Some(&keys(&["D-1.0", "D-1.1", "D-1.2"])));
        assert_eq!(paths(&every), [("/a", "/b"), ("/c", "/b")]);
        for none in [keys(&[]), keys(&["D-1.9", "D-2.0", "/a", "D-1"])] {
            assert!(pick(Some(&none)).is_empty(), "{none:?}");
        }
    }

    #[test]
    fn an_old_file_with_copies_is_offered_once_with_its_copies() {
        let report = report(vec![
            junk("J-1", "/a", 5),
            junk("J-2", "/b", 5),
            junk("J-3", "/old", 9),
            group("D-1", &["/a", "/b"], 5, "/a"),
        ]);
        let choices = Choices::new(&report, &|_| State::Here);
        assert_eq!((choices.junk.len(), choices.groups.len()), (1, 1));
        let all = choices.targets(None);
        assert_eq!(paths(&all), [("/old", ""), ("/b", "/a")]);
        // Once its copies are gone, the last one stays until a new scan.
        let choices = Choices::new(&report, &|f| gone(f, "/b"));
        assert!(choices.groups.is_empty());
        assert_eq!(paths(&choices.targets(None)), [("/old", "")]);
        assert_eq!(choices.last, 1);
        // The same when the other copy may or may not have moved.
        let choices = Choices::new(&report, &|f| match f.path.as_str() {
            "/b" => State::Unsure,
            _ => State::Here,
        });
        assert_eq!(paths(&choices.targets(None)), [("/old", "")]);
        assert_eq!((choices.last, choices.unsure), (1, vec!["/b"]));
    }

    #[test]
    fn protected_files_are_counted_and_never_chosen() {
        let report = report(vec![
            block(junk("J-1", "/p", 5)),
            junk("J-2", "/x", 5),
            junk("J-3", "/y", 5),
            block(group("D-1", &["/x", "/y"], 5, "/x")),
        ]);
        let choices = Choices::new(&report, &|_| State::Here);
        assert_eq!(choices.protected, 3);
        // A group that is left alone takes its files out of the old ones too.
        assert!(choices.targets(None).is_empty());
        let picked = keys(&["J-1", "J-3", "J-9"]);
        assert!(choices.targets(Some(&picked)).is_empty());
        assert_eq!(choices.not_offered(&report, &picked), ["/p", "/y"]);
        // A copy in a protected place still counts as a copy that stays.
        let report = super::tests::report(vec![
            junk("J-1", "/old", 5),
            group("D-1", &["/old", "/src/x"], 5, "/old"),
        ]);
        let choices = Choices::new(&report, &|f| match f.path.as_str() {
            "/src/x" => State::Protected,
            _ => State::Here,
        });
        assert_eq!(paths(&choices.targets(None)), [("/old", "")]);
    }

    #[test]
    fn two_spellings_of_one_path_are_one_file() {
        let mut report = report(vec![
            junk("J-1", "/t/a", 5),
            junk("J-2", "/T/a", 5),
            junk("J-3", "/t/b", 5),
            junk("J-4", "/T/b", 5),
            group("D-1", &["/t/a", "/t/b", "/T/a", "/T/b"], 5, "/T/a"),
            group("D-2", &["/t/c", "/T/c"], 5, "/t/c"),
            junk("J-5", "/t/c", 5),
            junk("J-6", "/T/c", 5),
        ]);
        let inode = |file: &mut File| file.identity = file.path.to_lowercase();
        for finding in report
            .results
            .iter_mut()
            .flat_map(|r| r.findings.iter_mut())
        {
            if let Some(junk) = &mut finding.junk {
                inode(&mut junk.file);
            }
            if let Some(duplicate) = &mut finding.duplicate {
                duplicate.members.iter_mut().for_each(inode);
            }
        }
        let choices = Choices::new(&report, &|_| State::Here);
        // `/t/a` is the suggested `/T/a`, so only `b` goes; `c` has no copy at all.
        let all = choices.targets(None);
        assert_eq!(paths(&all), [("/t/c", ""), ("/t/b", "/t/a")]);
    }
}
