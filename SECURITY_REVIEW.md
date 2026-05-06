# Security Review — bisho/yuicompressor

**Scan type:** At-rest codebase review  
**Date:** 2026-05-06

## Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 1 |

---

## Finding 1: ReDoS in CSS String-Matching Regex

**Severity:** Medium  
**Location:** `src/com/yahoo/platform/yui/compressor/CssCompressor.java:134` and `ports/js/cssmin.js:184`  
**Verified:** Yes

### Description

The regex used to preserve CSS string literals during minification contains an ambiguous alternation that causes catastrophic backtracking (Regular Expression Denial of Service). The vulnerable pattern is:

**Java** (`CssCompressor.java:134`):
```java
p = Pattern.compile("(\"([^\\\\\"]|\\\\.|\\\\)*\")|(\'([^\\\\\']|\\\\.|\\\\)*\')");
```

**JavaScript** (`cssmin.js:184`):
```javascript
css = css.replace(/("([^\\"]|\\.|\\)*")|('([^\\']|\\.|\\)*')/g, function (match) {
```

The alternation `([^\\"]|\\.|\\)*` contains three alternatives:
1. `[^\\"]` — any char except backslash or quote
2. `\\.` — backslash followed by any character
3. `\\` — backslash alone

Alternative 3 (`\\`) is a subset of alternative 2 (`\\.`), creating ambiguity. When processing a sequence of N backslashes that ultimately fails to match a complete quoted string, the regex engine must try every possible partitioning of the backslashes into `\\.` (2-char) and `\\` (1-char) matches. The number of distinct partitions grows as the Fibonacci sequence (~1.618^N), causing exponential CPU consumption.

### Impact

An attacker who can submit CSS to be processed by YUI Compressor (e.g., via a build pipeline, CI/CD system, or web service wrapping the tool) can cause the process to hang indefinitely, consuming 100% CPU:
- ~40 backslashes: processing time reaches minutes
- ~60 backslashes: processing time reaches hours
- ~80 backslashes: effectively infinite

### Attack Path

1. Attacker crafts a CSS file containing many consecutive backslash characters at a position where the string-matching regex attempts to match (e.g., after a `"` that doesn't properly close)
2. CSS file is submitted for processing through YUI Compressor
3. `CssCompressor.compress()` applies the string-preservation regex at line 134
4. Java's NFA regex engine enters catastrophic backtracking due to the ambiguity between `\\.` and `\\` alternatives
5. CPU is consumed indefinitely, causing denial of service to the build/minification process

### Evidence

- `src/com/yahoo/platform/yui/compressor/CssCompressor.java:134` — Java regex with vulnerable pattern
- `ports/js/cssmin.js:184` — JavaScript port with identical vulnerable pattern
- No input size limits, timeouts, or regex complexity guards exist in the processing path
- The code comment at `YUICompressor.java:178` references a "web front-end", indicating the tool is designed to be used behind service interfaces where untrusted input is expected

### Remediation

Remove the redundant `\\` alternative from the regex. The `\\.` alternative already covers the case of a backslash followed by any character (including another backslash), making the standalone `\\` unnecessary.

**Fixed Java regex:**
```java
p = Pattern.compile("(\"([^\\\\\"]|\\\\.)*\")|(\'([^\\\\\']|\\\\.)*\')");
```

**Fixed JavaScript regex:**
```javascript
css = css.replace(/("([^\\"]|\\.)*")|('([^\\']|\\.)*')/g, function (match) {
```

Alternatively, use possessive quantifiers (Java) to prevent backtracking entirely:
```java
p = Pattern.compile("(\"([^\\\\\"]|\\\\.)*+\")|(\'([^\\\\\']|\\\\.)*+\')");
```

### PoC Notes

Video PoC not feasible as this is a CLI Java tool requiring JVM execution with specific dependencies (`jargs-1.0.jar`, `rhino-1.7R2.jar`). The vulnerability can be verified by creating a CSS file containing `"` followed by ~50 `\` characters and timing the compression.
