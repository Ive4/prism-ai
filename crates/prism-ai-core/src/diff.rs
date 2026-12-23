// SPDX-License-Identifier: MIT

/// Line-based unified diff generator with 3 lines of context.
pub fn unified_diff(old_label: &str, new_label: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }

    let old_lines: Vec<&str> = split_lines_preserve_empty(old_text);
    let new_lines: Vec<&str> = split_lines_preserve_empty(new_text);

    // Avoid quadratic memory explosion on huge files.
    let ops = if old_lines.len() * new_lines.len() <= 4_000_000 {
        lcs_diff(&old_lines, &new_lines)
    } else {
        prefix_suffix_diff(&old_lines, &new_lines)
    };

    let mut out = String::new();
    out.push_str(&format!("--- {old_label}\n"));
    out.push_str(&format!("+++ {new_label}\n"));

    let context = 3usize;
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| match op {
            DiffOp::Equal(_) => None,
            _ => Some(i),
        })
        .collect();

    if changed_indices.is_empty() {
        return String::new();
    }

    // Group nearby changes into hunks.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut start = changed_indices[0].saturating_sub(context);
    let mut end = (changed_indices[0] + context + 1).min(ops.len());
    for &idx in &changed_indices[1..] {
        let next_start = idx.saturating_sub(context);
        let next_end = (idx + context + 1).min(ops.len());
        if next_start <= end {
            end = next_end;
        } else {
            hunks.push((start, end));
            start = next_start;
            end = next_end;
        }
    }
    hunks.push((start, end));

    for (h_start, h_end) in hunks {
        let mut old_pos = 1usize;
        let mut new_pos = 1usize;
        for op in &ops[..h_start] {
            match op {
                DiffOp::Equal(_) => {
                    old_pos += 1;
                    new_pos += 1;
                }
                DiffOp::Delete(_) => old_pos += 1,
                DiffOp::Insert(_) => new_pos += 1,
            }
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        if old_count == 0 {
            old_pos = old_pos.saturating_sub(1);
        }
        if new_count == 0 {
            new_pos = new_pos.saturating_sub(1);
        }
        out.push_str(&format!(
            "@@ -{old_pos},{old_count} +{new_pos},{new_count} @@\n"
        ));
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }

    out
}

enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn split_lines_preserve_empty(text: &str) -> Vec<&str> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.lines().collect()
    }
}

fn lcs_diff<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let n = old.len();
    let m = new.len();
    let mut dp = vec![0u32; (n + 1) * (m + 1)];
    let stride = m + 1;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if old[i] == new[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(DiffOp::Equal(old[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            ops.push(DiffOp::Delete(old[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(new[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Delete(old[i]));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Insert(new[j]));
        j += 1;
    }
    ops
}

fn prefix_suffix_diff<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < old.len().saturating_sub(prefix)
        && suffix < new.len().saturating_sub(prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mut ops = Vec::new();
    for line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }
    for line in &old[prefix..old.len() - suffix] {
        ops.push(DiffOp::Delete(line));
    }
    for line in &new[prefix..new.len() - suffix] {
        ops.push(DiffOp::Insert(line));
    }
    for line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_unified_diff_with_context() {
        let old = "a\nb\nc\nd\ne\n";
        let new = "a\nb\nC\nd\ne\n";
        let d = unified_diff("a.txt", "b.txt", old, new);
        assert!(d.contains("--- a.txt"));
        assert!(d.contains("+++ b.txt"));
        assert!(d.contains("-c"));
        assert!(d.contains("+C"));
        assert!(d.contains(" b"));
        assert!(d.contains(" d"));
    }

    #[test]
    fn returns_empty_when_identical() {
        assert!(unified_diff("a", "b", "same\n", "same\n").is_empty());
    }
}
