#!/bin/sh
# Blocks API keys, credential files, scan reports and live samples from entering git.
# Adapted from intel2sigma's scripts/check-secrets.sh.
#
#   scripts/check-secrets.sh --staged   what is about to be committed (pre-commit hook)
#   scripts/check-secrets.sh --status   everything `git status` shows: staged, modified
#                                       and untracked files (run it before `git add`)
#   scripts/check-secrets.sh --all      every tracked file (pre-push hook, or by hand)
#
# Nothing is sent anywhere and the matched value is never printed.
# Deliberate test values: add "secret-scan: allow" to the line, or list the path
# (git pathspec, one per line) in .secretscan-allow.

mode="${1:---staged}"
case "$mode" in --staged|--status|--all) ;; *)
    echo "usage: $0 [--staged|--status|--all]" >&2; exit 2 ;;
esac
top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "not a git repository" >&2; exit 2; }
cd "$top" || exit 2

# 1) Values that look like a secret.
p='sk-ant-[A-Za-z0-9_-]{20,}'
p="$p|(MALSCOPE_[A-Z]+_API_KEY|ANTHROPIC_API_KEY|VIRUSTOTAL_API_KEY|VT_API_KEY|ABUSEIPDB_API_KEY|ABUSECH_API_KEY|OPENAI_API_KEY)[\"' ]*[:=][\"' ]*[A-Za-z0-9_-]{20,}"
p="$p|(api[_-]?key|apikey|x-apikey|auth[_-]key|secret|token|passw(or)?d)[\"' ]*[:=][\"' ]*[A-Za-z0-9_/+=-]{24,}"
p="$p|-----BEGIN [A-Z ]*PRIVATE KEY-----"
p="$p|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}"
p="$p|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}"
patterns="$p"
allow_marker='secret-scan: allow'

# 2) Files that should never be committed: credentials, scan output, AI/TI caches.
bad_names='(^|/)(\.env(\..*)?|\.netrc|credentials\.json|intel-cache\.json|.*\.(pem|key|p12|pfx|kdbx)|id_rsa|id_ed25519|id_ecdsa)$|(^|/)malscope-reports/'

# Paths excluded from the content scan (this script and the allow list itself).
excl=":!scripts/check-secrets.sh"
allow_specs=""
if [ -f .secretscan-allow ]; then
    allow_specs=$(grep -vE '^[[:space:]]*(#|$)' .secretscan-allow | sed 's/^/:!/')
fi

list_files() {
    case "$mode" in
        --all) git ls-files ;;
        --staged) git diff --cached --name-only --diff-filter=ACMR ;;
        --status)
            { git diff --cached --name-only --diff-filter=ACMR
              git diff --name-only --diff-filter=ACMR
              git ls-files --others --exclude-standard; } | sort -u ;;
    esac
}

# Print "file:line: text" for every line a unified diff (-U0) adds.
added_lines() {
    awk '/^\+\+\+ /{f=substr($0,7); next}
         /^@@ /{split($3, a, ","); n=substr(a[1],2); next}
         /^\+/{print f":"n": "substr($0,2); n++}'
}

content_hits() {
    # shellcheck disable=SC2086
    case "$mode" in
        --all)
            git grep -nIiE -e "$patterns" -- . "$excl" $allow_specs 2>/dev/null ;;
        --staged)
            git diff --cached -U0 --diff-filter=ACMR -- . "$excl" $allow_specs |
                added_lines |
                grep -iE -e "$patterns" ;;
        --status)
            { git diff --cached -U0 --diff-filter=ACMR -- . "$excl" $allow_specs
              git diff -U0 --diff-filter=ACMR -- . "$excl" $allow_specs; } |
                added_lines |
                grep -iE -e "$patterns"
            git ls-files --others --exclude-standard -z -- . "$excl" $allow_specs |
                xargs -0 grep -nIiHE -e "$patterns" 2>/dev/null ;;
    esac | grep -v "$allow_marker"
}

# 3) Live samples: executable headers (MZ, ELF, Mach-O) in files to be committed.
#    malscope's tests build their fixtures at run time; samples never belong in git.
head_of() {
    if [ "$mode" = "--staged" ] || { [ "$mode" = "--all" ] && [ ! -f "$1" ]; }; then
        git cat-file blob ":$1" 2>/dev/null | head -c 4 | od -An -tx1 | tr -d ' \n'
    else
        head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n'
    fi
}
executables() {
    printf '%s\n' "$files" | while IFS= read -r f; do
        [ -n "$f" ] || continue
        case "$(head_of "$f")" in
            4d5a*|7f454c46|cffaedfe|cefaedfe|feedfacf|feedface|cafebabe) printf '%s\n' "$f" ;;
        esac
    done
}

files=$(list_files)
names=$(printf '%s\n' "$files" | grep -E "$bad_names")
hits=$(content_hits)
bins=$(executables)

if [ -z "$hits" ] && [ -z "$names" ] && [ -z "$bins" ]; then
    [ "$mode" = "--status" ] && echo "secret check: nothing sensitive in git status."
    exit 0
fi

echo ""
echo "BLOCKED: possible sensitive data (mode $mode). Nothing was committed or pushed."
echo ""
if [ -n "$names" ]; then
    echo "Files that hold credentials, caches or scan reports:"
    printf '%s\n' "$names" | sed 's/^/  /'
    echo ""
fi
if [ -n "$bins" ]; then
    echo "Executable files (possible live samples; Java class files also match):"
    printf '%s\n' "$bins" | sed 's/^/  /'
    echo ""
fi
if [ -n "$hits" ]; then
    echo "Lines that look like a key (value hidden):"
    printf '%s\n' "$hits" | sed -E 's/^([^:]+)(:[0-9]+)?:.*/  \1\2 <hidden>/' | sort -u
    echo ""
fi
echo "What to do:"
echo "  - Remove the key from the file, or unstage the file:  git restore --staged <file>"
echo "  - Store keys with:  malscope auth login --provider ai|virustotal|abusech|abuseipdb"
echo "  - Keep samples and reports outside the repository (malscope-reports/ is git-ignored)."
echo "  - If a real key was ever committed or pushed, revoke it and create a new one."
echo "  - Deliberate test value: add 'secret-scan: allow' to the line or the path to"
echo "    .secretscan-allow. To skip once: git commit --no-verify"
exit 1
