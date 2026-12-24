"""Bounded opt-in line lexicon CTC prefix beam; never force vocabulary matches."""
import json
import math
import os
import stat
import unicodedata

MAX_BYTES = 16 * 1024
MAX_ENTRIES = 64
MAX_TOKENS = 128
BEAM_WIDTH = 16
MIN_LOG_GAIN = math.log(1.25)
NEG_INF = -math.inf


def load_lexicon(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_BYTES:
            raise ValueError("invalid lexicon file")
        data = source.read(MAX_BYTES + 1)
    if len(data) != info.st_size:
        raise ValueError("lexicon changed while reading")
    words = json.loads(data.decode("utf-8"))
    if not isinstance(words, list) or not 1 <= len(words) <= MAX_ENTRIES:
        raise ValueError("invalid lexicon count")
    if any(not isinstance(word, str) or not 1 <= len(word) <= MAX_TOKENS
           or word != word.strip() or not word.isprintable()
           or unicodedata.normalize("NFC", word) != word for word in words):
        raise ValueError("invalid lexicon entry")
    if len(set(words)) != len(words):
        raise ValueError("duplicate lexicon entry")
    return words


def token_paths(words, dictionary):
    # Build only matching token prefixes, and refuse ambiguous tokenizations.
    index = {}
    for i, token in enumerate(dictionary[1:], 1):
        if token:
            index.setdefault(token[0], []).append((token, i))
    paths = []
    for word in words:
        # At most two alternatives per position are needed to detect ambiguity.
        ways = [[] for _ in range(len(word) + 1)]
        ways[0] = [()]
        for pos in range(len(word)):
            if not ways[pos]:
                continue
            for token, i in index.get(word[pos], ()):
                if word.startswith(token, pos):
                    end = pos + len(token)
                    for route in ways[pos]:
                        if len(ways[end]) < 2:
                            ways[end].append(route + (i,))
        if len(ways[-1]) == 1 and 1 <= len(ways[-1][0]) <= MAX_TOKENS:
            paths.append(ways[-1][0])
    return set(paths)


def add(a, b):
    if a == NEG_INF:
        return b
    if b == NEG_INF:
        return a
    return max(a, b) + math.log1p(math.exp(-abs(a-b)))


def prefix_beam(log_probs, candidates):
    # Each prefix stores separate masses ending in a blank and nonblank.
    # Repeating an emission without a blank stays at the same prefix.
    children = {}
    for path in candidates:
        for i, token in enumerate(path):
            children.setdefault(path[:i], set()).add(token)
    beam = {(): (0., NEG_INF)}
    for row in log_probs:
        updated = {}

        def accumulate(prefix, blank=NEG_INF, nonblank=NEG_INF):
            a, b = updated.get(prefix, (NEG_INF, NEG_INF))
            updated[prefix] = add(a, blank), add(b, nonblank)

        for prefix, (blank, nonblank) in beam.items():
            mass = add(blank, nonblank)
            accumulate(prefix, blank=mass + float(row[0]))
            last = prefix[-1] if prefix else None
            if last is not None:
                accumulate(prefix, nonblank=nonblank + float(row[last]))
            for token in children.get(prefix, ()):
                previous = blank if token == last else mass
                accumulate(prefix+(token,), nonblank=previous+float(row[token]))
        ranked = sorted(updated, key=lambda k: (-add(*updated[k]), k))
        beam = {k: updated[k] for k in ranked[:BEAM_WIDTH]
                if add(*updated[k]) != NEG_INF}
        if not beam:
            break
    return sorted((p for p in beam if p in candidates),
                  key=lambda p: (-add(*beam[p]), p))


def sequence_log_mass(log_probs, path):
    """Exact CTC forward score for one collapsed token sequence."""
    import numpy as np

    sequence = np.zeros(2*len(path)+1, dtype=np.intp)
    sequence[1::2] = path
    score = np.full(len(sequence), NEG_INF, dtype=np.float64)
    score[0] = 0.
    skip = np.zeros(len(sequence), dtype=bool)
    skip[2:] = (sequence[2:] != 0) & (sequence[2:] != sequence[:-2])
    for row in log_probs:
        one = np.concatenate(([NEG_INF], score[:-1]))
        two = np.full_like(score, NEG_INF)
        two[2:] = np.where(skip[2:], score[:-2], NEG_INF)
        score = np.logaddexp(np.logaddexp(score, one), two) + row[sequence]
    return float(np.logaddexp(score[-1], score[-2])) if path else float(score[0])


def edit_distance(a, b):
    row = list(range(len(b)+1))
    for i, x in enumerate(a, 1):
        next_row = [i]
        for j, y in enumerate(b, 1):
            next_row.append(min(row[j]+1, next_row[-1]+1, row[j-1]+(x != y)))
        row = next_row
    return row[-1]


def rescore(probs, dictionary, greedy, words):
    """Return tokens and status; exact mass must improve, not just match a lexicon."""
    import numpy as np

    greedy = tuple(greedy)
    if len(greedy) > MAX_TOKENS:
        return greedy, "greedy_outside_lexicon_limits"
    candidates = {p for p in token_paths(words, dictionary) if edit_distance(p, greedy) <= 2}
    if not candidates:
        return greedy, "no_nearby_lexicon_candidate"
    with np.errstate(divide="ignore"):
        logs = np.log(probs.astype(np.float64))
    ranked = prefix_beam(logs, candidates)
    if not ranked:
        return greedy, "no_complete_lexicon_beam"
    # Re-evaluate complete hypotheses exactly; beam pruning never supplies the
    # final likelihood comparison. Keep unconstrained greedy as the baseline.
    baseline = sequence_log_mass(logs, greedy)
    scored = [(sequence_log_mass(logs, p), p) for p in ranked]
    mass, best = min(scored, key=lambda x: (-x[0], x[1]))
    if best != greedy and math.isfinite(mass) and mass >= baseline + MIN_LOG_GAIN:
        return best, "lexicon_rescored"
    return greedy, "greedy_retained"
