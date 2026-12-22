"""Recover rectangular body-cell spans from dark, axis-aligned PDF table rules."""
from bisect import bisect_right

SCALE = 2
MIN_CELL = 16  # raster pixels, eight PDF points
MAX_ROWS = 256


def ruled_rows(raster, columns, top, bottom, words, row_groups):
    magic, dims, depth, pixels = raster.split(b"\n", 3)
    width, height = map(int, dims.split())
    if (magic != b"P5" or depth != b"255" or width <= 0 or height <= 0
            or width * height != len(pixels)):
        raise ValueError("invalid ruled-table raster")
    # Map known column and region boundaries onto 144 DPI pixels.
    xs = [round(x * SCALE) for x in columns]
    y0, y1 = round(top * SCALE), round(bottom * SCALE)
    if (xs[0] < 2 or xs[-1] >= width - 2 or y0 < 2 or y1 >= height - 2
            or y1 - y0 < 2 * MIN_CELL
            or any(b - a < MIN_CELL for a, b in zip(xs, xs[1:]))):
        raise ValueError("unsupported ruled-table dimensions")
    # Threshold only the raster of the submitted PDF. Ignore intersections when
    # measuring edges, so a crossing line cannot itself imply a closed edge.
    dark = pixels.translate(bytes(1 if n < 128 else 0 for n in range(256)))
    segments = [(a + 4, b - 4) for a, b in zip(xs, xs[1:])]

    def hscore(y, a, b):
        return dark[y * width + a:y * width + b].count(1) / (b - a)

    def vscore(x, a, b):
        return dark[a * width + x:b * width + x:width].count(1) / (b - a)

    # Any complete horizontal segment can reveal a row boundary, including a
    # separator omitted under a cell that spans two rows.
    bands = []
    for y in range(y0 - 2, y1 + 3):
        if any(hscore(y, a, b) >= .9 for a, b in segments):
            if bands and y == bands[-1][-1] + 1:
                bands[-1].append(y)
            else:
                bands.append([y])
    if not 3 <= len(bands) <= MAX_ROWS + 1 or any(len(b) > 5 for b in bands):
        raise ValueError("missing or ambiguous ruled-table row boundaries")
    ys = [b[len(b) // 2] for b in bands]
    if (abs(ys[0] - y0) > 2 or abs(ys[-1] - y1) > 2
            or any(b - a < MIN_CELL for a, b in zip(ys, ys[1:]))):
        raise ValueError("ruled-table boundaries do not match region")

    def classify(score):
        if score >= .9:
            return True
        if score <= .1:
            return False
        raise ValueError("ambiguous partial ruling")

    horizontal = [[classify(max(hscore(y, a, b) for y in band))
                   for a, b in segments] for band in bands]
    vertical = [[classify(max(vscore(x, a + 4, b - 4)
                              for x in range(cx - 2, cx + 3)))
                 for cx in xs] for a, b in zip(ys, ys[1:])]
    nr, nc = len(ys) - 1, len(xs) - 1
    if (not all(horizontal[0]) or not all(horizontal[-1])
            or any(not (r[0] and r[-1]) for r in vertical)):
        raise ValueError("ruled table is not enclosed")

    # A missing separator connects two adjacent atomic slots. Every connected
    # component must be a rectangle with no internal rule left over.
    def neighbors(r, c):
        if r and not horizontal[r][c]:
            yield r - 1, c
        if r + 1 < nr and not horizontal[r + 1][c]:
            yield r + 1, c
        if c and not vertical[r][c]:
            yield r, c - 1
        if c + 1 < nc and not vertical[r][c + 1]:
            yield r, c + 1

    owners = {}
    cells = {}
    for r in range(nr):
        for c in range(nc):
            if (r, c) in owners:
                continue
            origin = r, c
            stack = [origin]
            component = set()
            while stack:
                spot = stack.pop()
                if spot in component:
                    continue
                component.add(spot)
                stack.extend(neighbors(*spot))
            bottom_r = max(y for y, _ in component) + 1
            right_c = max(x for _, x in component) + 1
            if (component != {(y, x) for y in range(r, bottom_r) for x in range(c, right_c)}
                    or any(horizontal[y][x] for y in range(r + 1, bottom_r)
                           for x in range(c, right_c))
                    or any(vertical[y][x] for y in range(r, bottom_r)
                           for x in range(c + 1, right_c))):
                raise ValueError("nonrectangular or contradictory merged cell")
            if r == 0 and (bottom_r != 1 or right_c != c + 1):
                raise ValueError("merged headings are not supported")
            for spot in component:
                owners[spot] = origin
            cells[origin] = (bottom_r, right_c, [])

    for x0, wy0, x1, wy1, text in words:
        left, upper, right, lower = [v * SCALE for v in (x0, wy0, x1, wy1)]
        if right <= xs[0] or left >= xs[-1] or lower <= ys[0] or upper >= ys[-1]:
            continue
        if left < xs[0] or right > xs[-1] or upper < ys[0] or lower > ys[-1]:
            raise ValueError("word crosses ruled-table region")
        r = bisect_right(ys, upper) - 1
        c = bisect_right(xs, left) - 1
        orow, ocol = owners[r, c]
        br, rc, tokens = cells[orow, ocol]
        if right > xs[rc] or lower > ys[br]:
            raise ValueError("word crosses a ruled cell boundary")
        if not text.strip() or "\ufffd" in text:
            raise ValueError("unusable table text")
        tokens.append((wy0, x0, x1, text))

    rows = [[] for _ in range(nr)]
    for (r, c), (br, rc, tokens) in cells.items():
        lines = row_groups(tokens, 2.0)
        text = "\n".join(" ".join(t[3] for t in line) for line in lines)
        rows[r].append({"text": text, "rowspan": br-r, "colspan": rc-c})
    return rows
