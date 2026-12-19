"""Build the project report or the viva guide from their Markdown sources.

    python build_report.py          the report: ../chapters/*.md
    python build_report.py viva     the viva guide: ../viva/*.md

Reads the sources in file-name order and writes, next to this folder's parent:

    Academic-Project-Reference.md      the report in one Markdown file
    Academic-Project-Reference.docx    the report as an editable Word document
    Viva-Guide.docx                    the viva guide as an editable Word document

The viva guide has no combined Markdown file: its sources in ../viva are already Markdown.

Only the Python standard library is used. The Word file holds real headings, tables,
pictures, native Word equations and three fields (contents, figures, tables) that Word
fills in when the document is opened ("Update fields: Yes") or with Ctrl+A, F9.

Markdown subset understood here (the chapters use nothing else):
    # / ## / ### / #### headings        numbered lists ("1. ")           paragraphs
    **bold**  *italic*  `code`  [text](url)  $inline math$
    pipe tables, with an optional caption line "**Table 8.1** Caption" right above
    figures on a line of their own:  ![Figure 7.1 Caption](../diagrams/png/x.png)
    fenced code blocks                display equations:  $$ ... \tag{10.1} $$
"""
import math
import re
import struct
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
TITLE = "Deep Learning Based Anomaly Detection and Intrusion Identification in IIoT Networks"
# Each document: source folders, output name, the title heading of its front matter, and
# whether a combined Markdown file is written beside the Word file.
DOCUMENTS = {
    "report": {"folders": ("chapters",), "output": "Academic-Project-Reference", "title": TITLE,
               "markdown": True},
    "viva": {"folders": ("viva",), "output": "Viva-Guide", "title": "Viva Guide", "markdown": False},
}

PAGE_WIDTH, PAGE_HEIGHT = 11906, 16838                 # A4 in twentieths of a point
MARGIN_LEFT, MARGIN_RIGHT, MARGIN_TOP, MARGIN_BOTTOM = 1701, 1418, 1418, 1418
CONTENT_WIDTH = PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT    # twentieths of a point
EMU_PER_TWIP = 635
MAX_PICTURE_WIDTH = CONTENT_WIDTH * EMU_PER_TWIP
MAX_PICTURE_HEIGHT = int(20.5 * 360000)                  # 20.5 cm


# ------------------------------------------------------------------ Markdown blocks
def parse_blocks(text):
    """Split one Markdown file into simple blocks."""
    lines = text.replace("\r\n", "\n").split("\n")
    blocks, index = [], 0
    paragraph = []

    def flush():
        if paragraph:
            blocks.append(("paragraph", " ".join(part.strip() for part in paragraph)))
            paragraph.clear()

    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            flush()
            index += 1
            continue
        if stripped.startswith("```"):
            flush()
            body = []
            index += 1
            while index < len(lines) and not lines[index].strip().startswith("```"):
                body.append(lines[index])
                index += 1
            index += 1
            blocks.append(("code", "\n".join(body)))
            continue
        if stripped.startswith("$$"):
            flush()
            body = stripped[2:]
            while not body.rstrip().endswith("$$"):
                index += 1
                body += " " + lines[index].strip()
            body = body.rstrip()[:-2].strip()
            tag = re.search(r"\\tag\{([^}]*)\}", body)
            blocks.append(("equation", re.sub(r"\\tag\{[^}]*\}", "", body).strip(), tag.group(1) if tag else ""))
            index += 1
            continue
        heading = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if heading:
            flush()
            blocks.append(("heading", len(heading.group(1)), heading.group(2).strip()))
            index += 1
            continue
        figure = re.match(r"^!\[(.*)\]\((.*)\)$", stripped)
        if figure:
            flush()
            blocks.append(("figure", figure.group(1).strip(), figure.group(2).strip()))
            index += 1
            continue
        if stripped.startswith("|"):
            flush()
            rows = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                rows.append(lines[index].strip())
                index += 1
            cells = [split_row(row) for row in rows]
            header, body = cells[0], [row for row in cells[2:]] if len(cells) > 1 else []
            blocks.append(("table", header, body))
            continue
        item = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        if item:
            flush()
            items = []
            while index < len(lines):
                current = lines[index]
                match = re.match(r"^(\d+)\.\s+(.*)$", current.strip())
                if match:
                    items.append(match.group(2).strip())
                elif current.strip() and current.startswith((" ", "\t")) and items:
                    items[-1] += " " + current.strip()
                else:
                    break
                index += 1
            blocks.append(("list", items))
            continue
        paragraph.append(line)
        index += 1
    flush()
    return blocks


def split_row(row):
    inner = row.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|"):
        inner = inner[:-1]
    cells, current, in_code = [], "", False
    position = 0
    while position < len(inner):
        character = inner[position]
        if character == "`":
            in_code = not in_code
        if character == "\\" and position + 1 < len(inner) and inner[position + 1] == "|":
            current += "|"
            position += 2
            continue
        if character == "|" and not in_code:
            cells.append(current.strip())
            current = ""
        else:
            current += character
        position += 1
    cells.append(current.strip())
    return cells


INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\$[^$\n]+\$|\[[^\]]+\]\([^)]+\)|\*[^*\n]+\*)")


def inline_parts(text):
    """Yield (kind, value[, extra]) for the inline pieces of one paragraph."""
    for piece in INLINE.split(text):
        if not piece:
            continue
        if piece.startswith("**") and piece.endswith("**") and len(piece) > 4:
            yield ("bold", piece[2:-2])
        elif piece.startswith("`") and piece.endswith("`") and len(piece) > 2:
            yield ("code", piece[1:-1])
        elif piece.startswith("$") and piece.endswith("$") and len(piece) > 2:
            yield ("math", piece[1:-1])
        elif piece.startswith("[") and "](" in piece and piece.endswith(")"):
            label, url = piece[1:-1].split("](", 1)
            yield ("link", label, url)
        elif piece.startswith("*") and piece.endswith("*") and len(piece) > 2:
            yield ("italic", piece[1:-1])
        else:
            yield ("text", piece)


# ------------------------------------------------------------------ LaTeX subset -> Office Math
SYMBOLS = {
    "alpha": "α", "beta": "β", "gamma": "γ", "delta": "δ", "epsilon": "ε", "eta": "η", "theta": "θ", "lambda": "λ",
    "mu": "μ", "pi": "π", "rho": "ρ", "sigma": "σ", "tau": "τ", "phi": "φ", "omega": "ω", "Delta": "Δ", "Sigma": "Σ",
    "cdot": "·", "times": "×", "le": "≤", "leq": "≤", "ge": "≥", "geq": "≥", "ne": "≠", "neq": "≠", "approx": "≈",
    "in": "∈", "infty": "∞", "partial": "∂", "ldots": "…", "dots": "…", "rightarrow": "→", "to": "→", "pm": "±",
    "lvert": "|", "rvert": "|", "vert": "|", "lVert": "‖", "rVert": "‖", "nabla": "∇", "quad": "\u2003", "qquad": "\u2003\u2003",
    ",": "\u2009", ";": "\u2005", "!": "", " ": " ", "%": "%", "_": "_", "{": "{", "}": "}", "ell": "ℓ",
}
FUNCTIONS = {"log", "ln", "exp", "max", "min", "arg", "sign", "sin", "cos", "tanh", "softmax", "ReLU", "mean", "median"}
ACCENTS = {"hat": "\u0302", "bar": "\u0305", "tilde": "\u0303", "vec": "\u20d7"}


def tokenize(latex):
    tokens, position = [], 0
    while position < len(latex):
        character = latex[position]
        if character.isspace():
            position += 1
        elif character == "\\":
            match = re.match(r"\\([A-Za-z]+|.)", latex[position:])
            tokens.append(("command", match.group(1)))
            position += len(match.group(0))
        elif character in "{}^_":
            tokens.append((character, character))
            position += 1
        else:
            tokens.append(("char", character))
            position += 1
    return tokens


class MathParser:
    """Recursive-descent parser for the small LaTeX subset used in the chapters."""

    def __init__(self, latex):
        self.tokens = tokenize(latex)
        self.position = 0

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.position += 1
        return token

    def sequence(self, stop=None):
        items = []
        while True:
            kind, value = self.peek()
            if kind is None or (stop == "}" and kind == "}") or (stop == "right" and kind == "command" and value == "right"):
                break
            atom = self.atom()
            if atom is None:
                continue
            # A large operator takes everything that follows in its group as its body.
            if atom[0] == "nary":
                body = self.sequence(stop)
                items.append(("nary", atom[1], atom[2], atom[3], body))
                break
            items.append(atom)
        return items

    def group(self):
        kind, _ = self.peek()
        if kind == "{":
            self.take()
            items = self.sequence("}")
            self.take()
            return items
        atom = self.base()
        return [atom] if atom is not None else []

    def scripts(self):
        sub = sup = None
        while self.peek()[0] in ("_", "^"):
            kind, _ = self.take()
            if kind == "_":
                sub = self.group()
            else:
                sup = self.group()
        return sub, sup

    def atom(self):
        base = self.base()
        if base is None:
            return None
        if base[0] == "operator":
            sub, sup = self.scripts()
            return ("nary", base[1], sub, sup)
        sub, sup = self.scripts()
        if sub is None and sup is None:
            return base
        return ("script", [base], sub, sup)

    def base(self):
        kind, value = self.take()
        if kind == "char":
            return ("text", value, "italic" if value.isalpha() else "plain")
        if kind == "{":
            items = self.sequence("}")
            self.take()
            return ("group", items)
        if kind == "command":
            if value == "frac":
                return ("frac", self.group(), self.group())
            if value == "sqrt":
                return ("sqrt", self.group())
            if value in ("sum", "prod"):
                return ("operator", "∑" if value == "sum" else "∏")
            if value in ACCENTS:
                return ("accent", ACCENTS[value], self.group())
            if value in ("text", "mathrm", "operatorname", "mathit", "textit", "mathbf"):
                words = self.raw_group()
                return ("text", words, "bold" if value == "mathbf" else "italic" if value in ("mathit", "textit") else "plain")
            if value == "left":
                _, opening = self.take()
                opening = SYMBOLS.get(opening, opening) if opening != "." else ""
                items = self.sequence("right")
                self.take()
                _, closing = self.take()
                closing = SYMBOLS.get(closing, closing) if closing != "." else ""
                return ("delimited", opening, closing, items)
            if value in FUNCTIONS:
                return ("text", value, "plain")
            if value in SYMBOLS:
                return ("text", SYMBOLS[value], "plain")
            return ("text", value, "plain")
        return None

    def raw_group(self):
        """The literal characters of a {...} group, for \\text{...}."""
        kind, _ = self.take()
        if kind != "{":
            return ""
        words, depth = "", 1
        # Re-read from the source tokens: spaces were dropped by the tokenizer, so
        # \text{} content uses "~" or "\ " for a space.
        while self.position < len(self.tokens):
            kind, value = self.take()
            if kind == "{":
                depth += 1
            elif kind == "}":
                depth -= 1
                if depth == 0:
                    break
            elif kind == "command":
                words += SYMBOLS.get(value, value)
            else:
                words += " " if value == "~" else value
        return words


def math_run(text, style):
    properties = {"plain": '<m:rPr><m:sty m:val="p"/></m:rPr>', "bold": '<m:rPr><m:sty m:val="b"/></m:rPr>', "italic": ""}[style]
    return (f'<m:r>{properties}<w:rPr><w:rFonts w:ascii="Cambria Math" w:hAnsi="Cambria Math"/></w:rPr>'
            f'<m:t xml:space="preserve">{escape(text)}</m:t></m:r>')


def omml(items):
    output = []
    for item in items:
        kind = item[0]
        if kind == "text":
            output.append(math_run(item[1], item[2]))
        elif kind == "group":
            output.append(omml(item[1]))
        elif kind == "frac":
            output.append(f"<m:f><m:num>{omml(item[1])}</m:num><m:den>{omml(item[2])}</m:den></m:f>")
        elif kind == "sqrt":
            output.append(f'<m:rad><m:radPr><m:degHide m:val="1"/></m:radPr><m:deg/><m:e>{omml(item[1])}</m:e></m:rad>')
        elif kind == "accent":
            output.append(f'<m:acc><m:accPr><m:chr m:val="{item[1]}"/></m:accPr><m:e>{omml(item[2])}</m:e></m:acc>')
        elif kind == "delimited":
            output.append(f'<m:d><m:dPr><m:begChr m:val="{escape(item[1])}"/><m:endChr m:val="{escape(item[2])}"/></m:dPr>'
                          f"<m:e>{omml(item[3])}</m:e></m:d>")
        elif kind == "script":
            base, sub, sup = omml(item[1]), item[2], item[3]
            if sub is not None and sup is not None:
                output.append(f"<m:sSubSup><m:e>{base}</m:e><m:sub>{omml(sub)}</m:sub><m:sup>{omml(sup)}</m:sup></m:sSubSup>")
            elif sub is not None:
                output.append(f"<m:sSub><m:e>{base}</m:e><m:sub>{omml(sub)}</m:sub></m:sSub>")
            else:
                output.append(f"<m:sSup><m:e>{base}</m:e><m:sup>{omml(sup)}</m:sup></m:sSup>")
        elif kind == "nary":
            _, character, sub, sup, body = item
            hide_sub = '<m:subHide m:val="1"/>' if sub is None else ""
            hide_sup = '<m:supHide m:val="1"/>' if sup is None else ""
            output.append(f'<m:nary><m:naryPr><m:chr m:val="{character}"/><m:limLoc m:val="undOvr"/>{hide_sub}{hide_sup}</m:naryPr>'
                          f"<m:sub>{omml(sub or [])}</m:sub><m:sup>{omml(sup or [])}</m:sup><m:e>{omml(body)}</m:e></m:nary>")
    return "".join(output)


def latex_to_omml(latex):
    return f"<m:oMath>{omml(MathParser(latex).sequence())}</m:oMath>"


# ------------------------------------------------------------------ Word document parts
def png_size(path):
    with open(path, "rb") as handle:
        header = handle.read(24)
    if header[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"{path} is not a PNG file")
    return struct.unpack(">II", header[16:24])


# ------------------------------------------------------------------ table column widths
# Advance widths of Times New Roman for the printable ASCII characters from the space onwards,
# in thousandths of the font size. Consolas gives every character the same width.
TIMES_WIDTHS = [
    250, 333, 408, 500, 500, 833, 778, 180, 333, 333, 500, 564, 250, 333, 250, 278,
    500, 500, 500, 500, 500, 500, 500, 500, 500, 500, 278, 278, 564, 564, 564, 444,
    921, 722, 667, 667, 722, 611, 556, 722, 722, 333, 389, 722, 611, 889, 722, 722,
    556, 722, 667, 556, 611, 722, 722, 944, 722, 722, 611, 333, 278, 333, 469, 500,
    333, 444, 500, 444, 500, 444, 333, 500, 500, 278, 278, 500, 278, 778, 500, 500,
    500, 500, 333, 389, 278, 500, 500, 722, 500, 500, 444, 480, 200, 480, 541,
]
TIMES_BOLD_WIDTHS = [
    250, 333, 555, 500, 500, 1000, 833, 278, 333, 333, 500, 570, 250, 333, 250, 278,
    500, 500, 500, 500, 500, 500, 500, 500, 500, 500, 333, 333, 570, 570, 570, 500,
    930, 722, 667, 722, 722, 667, 611, 778, 778, 389, 500, 778, 667, 944, 722, 778,
    611, 778, 722, 556, 667, 722, 722, 1000, 722, 722, 667, 333, 278, 333, 581, 500,
    333, 500, 556, 444, 556, 444, 333, 500, 556, 278, 333, 556, 278, 833, 556, 500,
    556, 556, 444, 389, 333, 556, 500, 722, 500, 500, 444, 394, 220, 394, 520,
]
CONSOLAS_WIDTH = 550
CELL_MARGINS = 140                 # left and right margin of a table cell together, twentieths of a point
CELL_TOLERANCE = 45                # allowance for the border and for the error of the width estimate
BROKEN_PIECE_COST = 2.0            # a long identifier broken at the cell edge counts like two more lines


def text_width(text, size, bold=False, code=False):
    """Approximate width of a piece of text in twentieths of a point. The size is in half points."""
    if code:
        units = CONSOLAS_WIDTH * len(text)
    else:
        table = TIMES_BOLD_WIDTHS if bold else TIMES_WIDTHS
        units = sum(table[ord(character) - 32] if 32 <= ord(character) < 127 else 600 for character in text)
    return units * size / 100


def measure_cell(text, size, bold):
    """Return [width, gap before it] for every piece of a table cell that Word keeps on one line."""
    space = text_width(" ", size)
    pieces = []
    open_end = False                # the previous inline part ended without a space
    for part in inline_parts(text):
        kind, value = part[0], part[1]
        code = kind == "code"
        if kind == "math":
            value = re.sub(r"\\[a-zA-Z]+|[{}^_\\]", "", value)
        tokens = value.split()
        for position, token in enumerate(tokens):
            # Word may start a new line after a hyphen. Short compounds and identifiers such as FR-01 stay whole.
            fragments = [fragment for fragment in re.split(r"(?<=-)", token) if fragment] if len(token) > 14 else [token]
            for index, fragment in enumerate(fragments):
                width = text_width(fragment, size - 1 if code else size, bold=bold, code=code)
                if index > 0:
                    pieces.append([width, 0.0])                    # continues a long compound after its hyphen
                elif position == 0 and open_end and pieces and not value[:1].isspace():
                    pieces[-1][0] += width                         # joined to the previous part, no line break here
                else:
                    pieces.append([width, space])
        open_end = bool(tokens) and not value[-1:].isspace()
    return pieces


def wrapped_lines(pieces, available):
    """(lines, pieces that had to be broken) when a cell is set in a column of the given inner width."""
    lines, used, broken = 1, 0.0, 0
    for width, gap in pieces:
        gap = gap if used else 0.0
        if used + gap + width <= available:
            used += gap + width
        elif width <= available:
            lines += 1
            used = width
        else:                                                      # longer than a whole line: Word breaks it at the edge
            broken += 1
            pieces_of_line = math.ceil(width / available)
            lines += pieces_of_line - (0 if used else 1)
            used = width - (pieces_of_line - 1) * available
    return lines, broken


def column_widths(header, rows, size, total=None):
    """Column widths in twentieths of a point for a table that fills the text width.

    No column is narrower than its longest ordinary word. The remaining width is shared out so that
    the table needs as few lines as possible and as few long identifiers as possible are broken.
    """
    total = total or CONTENT_WIDTH
    columns = len(header)
    measured = [[measure_cell(header[column], size, True) for column in range(columns)]]
    measured += [[measure_cell(row[column] if column < len(row) else "", size, False) for column in range(columns)]
                 for row in rows]
    word_cap = text_width("n" * 17, size)
    minimums, weights = [], []
    for column in range(columns):
        widest = max([piece[0] for row in measured for piece in row[column]] or [0.0])
        minimums.append(int(math.ceil(min(widest, word_cap))) + CELL_MARGINS + CELL_TOLERANCE)
        longest = max([len(strip_markup(header[column]))]
                      + [len(strip_markup(row[column])) for row in rows if column < len(row)])
        weights.append(min(max(longest, 6), 60))
    if sum(minimums) >= total:
        widths = [int(value * total / sum(minimums)) for value in minimums]
        widths[-1] += total - sum(widths)
        return widths

    # starting point: in proportion to the longest entry, raised to the minimum where necessary
    widths = [total * weight / sum(weights) for weight in weights]
    for _ in range(columns):
        short = [column for column in range(columns) if widths[column] < minimums[column]]
        if not short:
            break
        needed = sum(minimums[column] - widths[column] for column in short)
        slack = {column: widths[column] - minimums[column] for column in range(columns) if widths[column] > minimums[column]}
        available = sum(slack.values())
        for column in short:
            widths[column] = minimums[column]
        for column, value in slack.items():
            widths[column] -= needed * value / available
    widths = [max(int(width), minimums[column]) for column, width in enumerate(widths)]
    widest_column = max(range(columns), key=lambda column: widths[column])
    widths[widest_column] += total - sum(widths)

    # improvement: move width between two columns while the table becomes shorter
    cache = {}

    def column_cost(column, width):
        key = (column, width)
        if key not in cache:
            inner = width - CELL_MARGINS - CELL_TOLERANCE
            cache[key] = [wrapped_lines(row[column], inner) for row in measured]
        return cache[key]

    def cost(candidate):
        per_column = [column_cost(column, candidate[column]) for column in range(columns)]
        value = 0.0
        for row in range(len(measured)):
            cells = [per_column[column][row] for column in range(columns)]
            value += max(lines for lines, _ in cells)                       # height of the row
            value += 0.02 * sum(lines for lines, _ in cells)                # prefer evenly filled cells
            value += BROKEN_PIECE_COST * sum(broken for _, broken in cells)
        return value

    best = cost(widths)
    for _ in range(200):
        improved = False
        for step in (640, 320, 160, 80, 40):
            for giver in range(columns):
                for taker in range(columns):
                    if giver == taker or widths[giver] - step < minimums[giver]:
                        continue
                    candidate = list(widths)
                    candidate[giver] -= step
                    candidate[taker] += step
                    value = cost(candidate)
                    if value < best - 1e-9:
                        best, widths, improved = value, candidate, True
        if not improved:
            break
    return widths


class WordDocument:
    def __init__(self):
        self.body = []
        self.media = []                    # (name inside the package, source path)
        self.relationships = []            # (id, type, target, external)
        self.bookmark = 0
        self.picture = 0

    # ---- runs
    def run(self, text, bold=False, italic=False, code=False, size=None, color=None):
        properties = ""
        if code:
            properties += '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
        if bold:
            properties += "<w:b/>"
        if italic:
            properties += "<w:i/>"
        if color:
            properties += f'<w:color w:val="{color}"/>'
        if code and size is None:
            size = 19
        if size:
            properties += f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>'
        properties = f"<w:rPr>{properties}</w:rPr>" if properties else ""
        return f'<w:r>{properties}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'

    def inline(self, text, size=None, bold=False):
        output = []
        for part in inline_parts(text):
            kind = part[0]
            if kind == "bold":
                output.append(self.inline_plain(part[1], size, bold=True))
            elif kind == "italic":
                output.append(self.run(part[1], italic=True, size=size, bold=bold))
            elif kind == "code":
                output.append(self.run(part[1], code=True, size=(size - 1) if size else None, bold=bold))
            elif kind == "math":
                output.append(latex_to_omml(part[1]))
            elif kind == "link":
                self.relationships.append((f"rLink{len(self.relationships) + 1}",
                                           "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
                                           part[2], True))
                relation = self.relationships[-1][0]
                output.append(f'<w:hyperlink r:id="{relation}" w:history="1">'
                              f'{self.run(part[1], size=size, color="1F3864", bold=bold)}</w:hyperlink>')
            else:
                output.append(self.run(part[1], size=size, bold=bold))
        return "".join(output)

    def inline_plain(self, text, size, bold):
        """Bold text may still hold code spans."""
        output = []
        for piece in re.split(r"(`[^`]+`)", text):
            if piece.startswith("`") and piece.endswith("`") and len(piece) > 2:
                output.append(self.run(piece[1:-1], code=True, bold=bold, size=(size - 1) if size else None))
            elif piece:
                output.append(self.run(piece, bold=bold, size=size))
        return "".join(output)

    # ---- blocks
    def paragraph(self, text, style=None, keep_next=False, align=None):
        properties = ""
        if style:
            properties += f'<w:pStyle w:val="{style}"/>'
        if keep_next:
            properties += "<w:keepNext/>"
        if align:
            properties += f'<w:jc w:val="{align}"/>'
        properties = f"<w:pPr>{properties}</w:pPr>" if properties else ""
        self.body.append(f"<w:p>{properties}{self.inline(text)}</w:p>")

    def heading(self, level, text):
        self.bookmark += 1
        name = f"_Toc{self.bookmark:06d}"
        page_break = "<w:pageBreakBefore/>" if level == 1 else ""
        self.body.append(
            f'<w:p><w:pPr><w:pStyle w:val="Heading{level}"/>{page_break}</w:pPr>'
            f'<w:bookmarkStart w:id="{self.bookmark}" w:name="{name}"/>{self.inline(text)}'
            f'<w:bookmarkEnd w:id="{self.bookmark}"/></w:p>')

    def numbered_list(self, items, number_id):
        for item in items:
            self.body.append(
                f'<w:p><w:pPr><w:pStyle w:val="ListParagraph"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="{number_id}"/></w:numPr>'
                f"</w:pPr>{self.inline(item)}</w:p>")

    def code(self, text):
        for line in text.split("\n"):
            self.body.append(f'<w:p><w:pPr><w:pStyle w:val="CodeBlock"/></w:pPr>{self.run(line or " ", code=True, size=17)}</w:p>')
        self.body.append('<w:p><w:pPr><w:spacing w:before="0" w:after="60" w:line="120" w:lineRule="exact"/></w:pPr></w:p>')

    def equation(self, latex, tag):
        number_width = 1000
        math = ('<m:oMathPara><m:oMathParaPr><m:jc m:val="center"/></m:oMathParaPr>'
                f"{latex_to_omml(latex)}</m:oMathPara>")
        number = f'<w:r><w:t xml:space="preserve">({escape(tag)})</w:t></w:r>' if tag else ""
        self.body.append(
            f'<w:tbl><w:tblPr><w:tblW w:w="{CONTENT_WIDTH}" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr>'
            f'<w:tblGrid><w:gridCol w:w="{CONTENT_WIDTH - number_width}"/><w:gridCol w:w="{number_width}"/></w:tblGrid>'
            f'<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr><w:tcW w:w="{CONTENT_WIDTH - number_width}" w:type="dxa"/>'
            f'<w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:pStyle w:val="Equation"/></w:pPr>{math}</w:p></w:tc>'
            f'<w:tc><w:tcPr><w:tcW w:w="{number_width}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>'
            f'<w:p><w:pPr><w:pStyle w:val="Equation"/><w:jc w:val="right"/></w:pPr>{number}</w:p></w:tc></w:tr></w:tbl>')
        self.body.append('<w:p><w:pPr><w:spacing w:before="0" w:after="60" w:line="120" w:lineRule="exact"/></w:pPr></w:p>')

    def table(self, header, rows):
        columns = len(header)
        size = 18 if columns <= 4 else 17 if columns <= 6 else 15
        widths = column_widths(header, rows, size)
        grid = "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)
        borders = "".join(f'<w:{edge} w:val="single" w:sz="4" w:space="0" w:color="7F7F7F"/>'
                          for edge in ("top", "left", "bottom", "right", "insideH", "insideV"))
        output = [f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders>'
                  '<w:tblLayout w:type="fixed"/><w:tblCellMar><w:left w:w="70" w:type="dxa"/><w:right w:w="70" w:type="dxa"/>'
                  f"</w:tblCellMar></w:tblPr><w:tblGrid>{grid}</w:tblGrid>"]

        def row_xml(cells, is_header):
            row_properties = "<w:trPr><w:cantSplit/>" + ("<w:tblHeader/>" if is_header else "") + "</w:trPr>"
            cells_xml = []
            for column in range(columns):
                text = cells[column] if column < len(cells) else ""
                shade = '<w:shd w:val="clear" w:color="auto" w:fill="E7ECF4"/>' if is_header else ""
                cells_xml.append(
                    f'<w:tc><w:tcPr><w:tcW w:w="{widths[column]}" w:type="dxa"/>{shade}</w:tcPr>'
                    f'<w:p><w:pPr><w:pStyle w:val="TableText"/></w:pPr>{self.inline(text, size=size, bold=is_header)}</w:p></w:tc>')
            return f"<w:tr>{row_properties}{''.join(cells_xml)}</w:tr>"

        output.append(row_xml(header, True))
        output.extend(row_xml(row, False) for row in rows)
        output.append("</w:tbl>")
        self.body.append("".join(output))
        self.body.append('<w:p><w:pPr><w:spacing w:before="0" w:after="120"/></w:pPr></w:p>')

    def figure(self, caption, path):
        width, height = png_size(path)
        emu_width = MAX_PICTURE_WIDTH
        emu_height = int(emu_width * height / width)
        natural_width = int(width * 9525 * 0.62)             # screenshots are not blown up beyond their own size
        if natural_width < emu_width:
            emu_width, emu_height = natural_width, int(natural_width * height / width)
        if emu_height > MAX_PICTURE_HEIGHT:
            emu_height = MAX_PICTURE_HEIGHT
            emu_width = int(emu_height * width / height)
        self.picture += 1
        name = f"image{self.picture}.png"
        relation = f"rImage{self.picture}"
        self.media.append((name, path))
        self.relationships.append((relation, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
                                   f"media/{name}", False))
        drawing = (
            f'<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{emu_width}" cy="{emu_height}"/>'
            f'<wp:docPr id="{self.picture}" name="Picture {self.picture}" descr="{escape(caption, {chr(34): "&quot;"})}"/>'
            '<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/>'
            '</wp:cNvGraphicFramePr><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
            '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr>'
            f'<pic:cNvPr id="{self.picture}" name="{name}"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill>'
            f'<a:blip r:embed="{relation}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/>'
            f'<a:ext cx="{emu_width}" cy="{emu_height}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
            "</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>")
        self.body.append(f'<w:p><w:pPr><w:pStyle w:val="Figure"/><w:keepNext/></w:pPr><w:r>{drawing}</w:r></w:p>')
        self.caption(caption, "FigureCaption")

    def caption(self, text, style):
        match = re.match(r"^((?:Figure|Table)\s+[A-Z0-9.]+)\s*(.*)$", text)
        if match:
            content = self.run(match.group(1) + " ", bold=True, size=20) + self.inline(match.group(2), size=20)
        else:
            content = self.inline(text, size=20)
        keep = "<w:keepNext/>" if style == "TableCaption" else ""
        self.body.append(f'<w:p><w:pPr><w:pStyle w:val="{style}"/>{keep}</w:pPr>{content}</w:p>')

    def field(self, instruction, placeholder):
        self.body.append(
            '<w:p><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>'
            f'<w:r><w:instrText xml:space="preserve"> {escape(instruction)} </w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
            f'<w:r><w:t xml:space="preserve">{escape(placeholder)}</w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')

    def page_break(self):
        self.body.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    # ---- package
    def save(self, path, list_count):
        namespaces = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
                      'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" '
                      'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"')
        section = (f'<w:sectPr><w:footerReference w:type="default" r:id="rFooter1"/><w:pgSz w:w="{PAGE_WIDTH}" w:h="{PAGE_HEIGHT}"/>'
                   f'<w:pgMar w:top="{MARGIN_TOP}" w:right="{MARGIN_RIGHT}" w:bottom="{MARGIN_BOTTOM}" w:left="{MARGIN_LEFT}" '
                   'w:header="709" w:footer="709" w:gutter="0"/></w:sectPr>')
        document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {namespaces}><w:body>'
                    f'{"".join(self.body)}{section}</w:body></w:document>')
        relationships = [
            ("rStyles", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", "styles.xml", False),
            ("rNumbering", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering", "numbering.xml", False),
            ("rSettings", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings", "settings.xml", False),
            ("rFooter1", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer", "footer1.xml", False),
            *self.relationships,
        ]
        rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                + "".join(f'<Relationship Id="{identifier}" Type="{kind}" Target="{escape(target, {chr(34): "&quot;"})}"'
                          + (' TargetMode="External"' if external else "") + "/>"
                          for identifier, kind, target, external in relationships)
                + "</Relationships>")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package:
            package.writestr("[Content_Types].xml", CONTENT_TYPES)
            package.writestr("_rels/.rels", ROOT_RELS)
            package.writestr("word/document.xml", document)
            package.writestr("word/_rels/document.xml.rels", rels)
            package.writestr("word/styles.xml", STYLES)
            package.writestr("word/numbering.xml", numbering_xml(list_count))
            package.writestr("word/settings.xml", SETTINGS)
            package.writestr("word/footer1.xml", FOOTER)
            for name, source in self.media:
                package.write(source, f"word/media/{name}")


def strip_markup(text):
    return re.sub(r"[*`$]|\[([^\]]+)\]\([^)]+\)", lambda match: match.group(1) or "", text)


CONTENT_TYPES = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                 '<Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>'
                 '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                 '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
                 '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>'
                 '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
                 '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
                 "</Types>")
ROOT_RELS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
             "</Relationships>")
SETTINGS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"><w:defaultTabStop w:val="720"/>'
            '<w:updateFields w:val="true"/>'
            '<w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat>'
            '<m:mathPr><m:mathFont m:val="Cambria Math"/><m:dispDef/><m:defJc m:val="centerGroup"/></m:mathPr>'
            "</w:settings>")
FOOTER = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:pPr><w:jc w:val="center"/></w:pPr>'
          '<w:r><w:rPr><w:sz w:val="20"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>'
          '<w:r><w:rPr><w:sz w:val="20"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
          '<w:r><w:rPr><w:sz w:val="20"/></w:rPr><w:fldChar w:fldCharType="separate"/></w:r>'
          '<w:r><w:rPr><w:sz w:val="20"/></w:rPr><w:t>1</w:t></w:r>'
          '<w:r><w:rPr><w:sz w:val="20"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>')


def style(identifier, name, based_on="Normal", paragraph="", run="", kind="paragraph", next_style=None, outline=None):
    based = f'<w:basedOn w:val="{based_on}"/>' if based_on else ""
    following = f'<w:next w:val="{next_style}"/>' if next_style else ""
    if outline is not None:
        paragraph += f'<w:outlineLvl w:val="{outline}"/>'
    return (f'<w:style w:type="{kind}" w:styleId="{identifier}"><w:name w:val="{name}"/>{based}{following}<w:qFormat/>'
            f"<w:pPr>{paragraph}</w:pPr><w:rPr>{run}</w:rPr></w:style>")


FONT = '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman" w:eastAsia="Times New Roman"/>'
STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    f'<w:docDefaults><w:rPrDefault><w:rPr>{FONT}<w:sz w:val="24"/><w:szCs w:val="24"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault>'
    '<w:pPrDefault><w:pPr><w:spacing w:after="140" w:line="320" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/>'
    '<w:pPr><w:jc w:val="both"/></w:pPr></w:style>'
    + style("Title", "Title", paragraph='<w:spacing w:before="2400" w:after="360" w:line="276" w:lineRule="auto"/><w:jc w:val="center"/>',
            run='<w:b/><w:sz w:val="40"/><w:szCs w:val="40"/>')
    + style("Subtitle", "Subtitle", paragraph='<w:spacing w:after="240"/><w:jc w:val="center"/>', run='<w:sz w:val="28"/><w:szCs w:val="28"/>')
    + style("Heading1", "heading 1", next_style="Normal", outline=0,
            paragraph='<w:keepNext/><w:keepLines/><w:spacing w:before="0" w:after="360" w:line="276" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:b/><w:sz w:val="34"/><w:szCs w:val="34"/>')
    + style("Heading2", "heading 2", next_style="Normal", outline=1,
            paragraph='<w:keepNext/><w:keepLines/><w:spacing w:before="320" w:after="160" w:line="276" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:b/><w:sz w:val="28"/><w:szCs w:val="28"/>')
    + style("Heading3", "heading 3", next_style="Normal", outline=2,
            paragraph='<w:keepNext/><w:keepLines/><w:spacing w:before="240" w:after="120" w:line="276" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:b/><w:sz w:val="25"/><w:szCs w:val="25"/>')
    + style("Heading4", "heading 4", next_style="Normal", outline=3,
            paragraph='<w:keepNext/><w:keepLines/><w:spacing w:before="200" w:after="100" w:line="276" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:b/><w:i/><w:sz w:val="24"/><w:szCs w:val="24"/>')
    + style("ListParagraph", "List Paragraph", paragraph='<w:spacing w:after="90"/><w:ind w:left="567" w:hanging="425"/>')
    + style("TableText", "Table Text", paragraph='<w:spacing w:before="30" w:after="30" w:line="240" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:sz w:val="18"/><w:szCs w:val="18"/>')
    + style("CodeBlock", "Code Block",
            paragraph='<w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/><w:spacing w:before="0" w:after="0" w:line="230" w:lineRule="auto"/>'
                      '<w:ind w:left="170" w:right="170"/><w:jc w:val="left"/>',
            run='<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/><w:sz w:val="17"/><w:szCs w:val="17"/>')
    + style("Figure", "Figure", paragraph='<w:spacing w:before="160" w:after="60" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/>')
    + style("FigureCaption", "Figure Caption", paragraph='<w:spacing w:before="40" w:after="220" w:line="252" w:lineRule="auto"/><w:jc w:val="center"/>',
            run='<w:sz w:val="20"/><w:szCs w:val="20"/>')
    + style("TableCaption", "Table Caption", paragraph='<w:spacing w:before="200" w:after="80" w:line="252" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:sz w:val="20"/><w:szCs w:val="20"/>')
    + style("Equation", "Equation", paragraph='<w:spacing w:before="100" w:after="100"/><w:jc w:val="center"/>')
    + style("TOCHeading", "TOC Heading", paragraph='<w:spacing w:before="0" w:after="300"/><w:jc w:val="left"/>',
            run='<w:b/><w:sz w:val="34"/><w:szCs w:val="34"/>')
    + style("TOC1", "toc 1", paragraph='<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8780"/></w:tabs><w:spacing w:before="80" w:after="40" w:line="264" w:lineRule="auto"/><w:jc w:val="left"/>',
            run="<w:b/>")
    + style("TOC2", "toc 2", paragraph='<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8780"/></w:tabs><w:spacing w:after="20" w:line="252" w:lineRule="auto"/><w:ind w:left="280"/><w:jc w:val="left"/>',
            run='<w:sz w:val="22"/><w:szCs w:val="22"/>')
    + style("TOC3", "toc 3", paragraph='<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8780"/></w:tabs><w:spacing w:after="20" w:line="252" w:lineRule="auto"/><w:ind w:left="560"/><w:jc w:val="left"/>',
            run='<w:sz w:val="21"/><w:szCs w:val="21"/>')
    # level 4 is not part of the table of contents; the lists of figures and tables use it, so that they are not bold
    + style("TOC4", "toc 4", paragraph='<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8780"/></w:tabs><w:spacing w:after="30" w:line="252" w:lineRule="auto"/><w:ind w:left="0"/><w:jc w:val="left"/>',
            run='<w:sz w:val="22"/><w:szCs w:val="22"/>')
    + style("TableofFigures", "table of figures", paragraph='<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8780"/></w:tabs><w:spacing w:after="30" w:line="252" w:lineRule="auto"/><w:jc w:val="left"/>',
            run='<w:sz w:val="22"/><w:szCs w:val="22"/>')
    + "</w:styles>")


def numbering_xml(count):
    abstract = ('<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/>'
                '<w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/>'
                '<w:pPr><w:ind w:left="567" w:hanging="425"/></w:pPr></w:lvl></w:abstractNum>')
    numbers = "".join(f'<w:num w:numId="{number}"><w:abstractNumId w:val="0"/><w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/>'
                      "</w:lvlOverride></w:num>" for number in range(1, count + 2))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">{abstract}{numbers}</w:numbering>')


# ------------------------------------------------------------------ assembling
def sources(folders):
    files = [path for folder in folders for path in sorted((BASE / folder).glob("*.md"))]
    return [path for path in files if not path.name.startswith("_")]


def build(name="report"):
    settings = DOCUMENTS[name]
    title, output_name = settings["title"], settings["output"]
    document = WordDocument()
    combined = []
    figures, tables, headings = [], [], []
    list_count = 0
    files = sources(settings["folders"])
    front = [path for path in files if path.name.startswith("00")]
    rest = [path for path in files if not path.name.startswith("00")]

    def emit(path, toc_after_first_heading=False):
        nonlocal list_count
        blocks = parse_blocks(path.read_text(encoding="utf-8"))
        pending_caption = None
        for position, block in enumerate(blocks):
            kind = block[0]
            if kind == "heading":
                level, text = block[1], block[2]
                if path.name.startswith("00") and level == 1 and text == title:
                    document.body.append(f'<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr>{document.inline(text)}</w:p>')
                elif path.name.startswith("00"):
                    document.body.append(f'<w:p><w:pPr><w:pStyle w:val="TOCHeading"/><w:pageBreakBefore/></w:pPr>'
                                         f"{document.inline(text)}</w:p>")
                else:
                    document.heading(level, text)
                    if not path.name.startswith("00"):
                        headings.append((level, text))
            elif kind == "paragraph":
                text = block[1]
                following = blocks[position + 1][0] if position + 1 < len(blocks) else None
                if re.match(r"^\*\*Table\s+[A-Z0-9.]+\*\*", text) and following == "table":
                    plain = re.sub(r"^\*\*(Table\s+[A-Z0-9.]+)\*\*\s*", r"\1 ", text)
                    tables.append(plain)
                    document.caption(plain, "TableCaption")
                elif path.name.startswith("00") and text.startswith("[[") and text.endswith("]]"):
                    name = text[2:-2].strip()
                    if name == "TOC":
                        document.field('TOC \\o "1-3" \\h \\z \\u', "Right-click here and choose Update Field to build the table of contents.")
                    elif name == "LOF":
                        document.field('TOC \\h \\z \\t "Figure Caption,4"', "Right-click here and choose Update Field to build the list of figures.")
                    elif name == "LOT":
                        document.field('TOC \\h \\z \\t "Table Caption,4"', "Right-click here and choose Update Field to build the list of tables.")
                    elif name == "PAGEBREAK":
                        document.page_break()
                elif path.name.startswith("00") and text.startswith("{subtitle}"):
                    document.body.append(f'<w:p><w:pPr><w:pStyle w:val="Subtitle"/></w:pPr>{document.inline(text[len("{subtitle}"):].strip())}</w:p>')
                else:
                    document.paragraph(text)
            elif kind == "list":
                list_count += 1
                document.numbered_list(block[1], list_count)
            elif kind == "table":
                document.table(block[1], block[2])
            elif kind == "figure":
                caption, target = block[1], block[2]
                source = (path.parent / target).resolve()
                if not source.is_file():
                    raise FileNotFoundError(f"{path.name}: picture not found: {target}")
                figures.append(caption)
                document.figure(caption, source)
            elif kind == "code":
                document.code(block[1])
            elif kind == "equation":
                document.equation(block[1], block[2])

    for path in front:
        emit(path)
    for path in rest:
        emit(path)

    # ---- combined Markdown: the same files, with picture paths relative to the output file
    def relocated(path):
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        return re.sub(r"(!\[[^\]]*\]\()\.\./", r"\1", text)

    contents = ["## Contents", ""]
    number = 0
    for level, text in headings:
        if level == 1:
            number += 1
            contents.append(f"{number}. {text}")
    contents.append("")
    figure_list = ["## List of figures", ""] + [f"{position}. {caption}" for position, caption in enumerate(figures, start=1)] + [""]
    table_list = ["## List of tables", ""] + [f"{position}. {caption}" for position, caption in enumerate(tables, start=1)] + [""]
    for path in front:
        text = relocated(path)
        text = text.replace("[[TOC]]", "\n".join(contents)).replace("[[LOF]]", "\n".join(figure_list)).replace("[[LOT]]", "\n".join(table_list))
        text = text.replace("[[PAGEBREAK]]", "").replace("{subtitle}", "")
        text = re.sub(r"^## (Contents|List of figures|List of tables)\n\n## \1", r"## \1", text, flags=re.M)
        combined.append(text.strip() + "\n")
    for path in rest:
        combined.append(relocated(path).strip() + "\n")
    if settings["markdown"]:
        (BASE / f"{output_name}.md").write_text("\n\n".join(combined), encoding="utf-8", newline="\n")
    document.save(BASE / f"{output_name}.docx", list_count)
    print(f"{len(files)} source files, {len(headings)} headings, {len(figures)} figures, {len(tables)} tables, {list_count} lists")
    return {"files": len(files), "headings": len(headings), "figures": figures, "tables": tables}


if __name__ == "__main__":
    requested = sys.argv[1] if len(sys.argv) > 1 else "report"
    if requested not in DOCUMENTS:
        sys.exit(f"Unknown document {requested!r}; choose one of {', '.join(DOCUMENTS)}.")
    build(requested)
