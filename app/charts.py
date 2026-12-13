"""Grafiken als SVG, vom Server gezeichnet – ohne Skript im Browser.

Farben und Schrift kommen aus der Stilvorlage (Klassen), nicht aus dem SVG: So folgt die Grafik dem hellen und dem
dunklen Erscheinungsbild, und die Seite braucht keine Ausnahme in ihren Schutz-Kopfzeilen.
"""
import math
from datetime import datetime

from markupsafe import Markup, escape

W, H = 960, 260
LEFT, RIGHT, TOP, BOTTOM = 56, 14, 12, 26


def _nice(low, high):
    """Rundet den Bereich der Achse auf glatte Zahlen."""
    if high - low < 1e-9:
        low, high = low - 1, high + 1
    step = 10 ** math.floor(math.log10((high - low) / 4))
    for factor in (1, 2, 5, 10):
        if (high - low) / (step * factor) <= 5:
            step *= factor
            break
    return math.floor(low / step) * step, math.ceil(high / step) * step, step


def _text(value):
    return ("%.3f" % value).rstrip("0").rstrip(".")


def line(points, start, end, marks=(), label="", floor=None):
    """Linie über die Zeit. ``points``: [(Sekunden, Wert)], ``start``/``end``: Rand der Zeitachse in Sekunden,
    ``marks``: [(Wert, 'warn' | 'crit')] für waagrechte Linien der Grenzwerte, soweit sie in den Bereich fallen."""
    if not points:
        return Markup("")
    values = [v for _, v in points]
    low, high, step = _nice(min(values), max(values))
    if floor is not None and low < floor:       # ein Wert, den es unter dieser Grenze nicht gibt (Last, Prozent)
        low = floor
    span_t, span_v = max(end - start, 1), high - low

    def x(at):
        return LEFT + (at - start) / span_t * (W - LEFT - RIGHT)

    def y(value):
        return TOP + (high - value) / span_v * (H - TOP - BOTTOM)

    out = ['<svg class="chart" viewBox="0 0 {} {}" role="img" aria-label="{}">'.format(W, H, escape(label))]
    value = low
    while value <= high + step / 2:              # waagrechte Hilfslinien mit Beschriftung
        out.append('<line class="grid" x1="{}" y1="{:.1f}" x2="{}" y2="{:.1f}"/>'.format(LEFT, y(value), W - RIGHT, y(value)))
        out.append('<text x="{}" y="{:.1f}" text-anchor="end">{}</text>'.format(LEFT - 6, y(value) + 4, _text(value)))
        value += step
    for mark, kind in marks:
        if low <= mark <= high:
            out.append('<line class="limit {}" x1="{}" y1="{:.1f}" x2="{}" y2="{:.1f}"/>'.format(
                "crit" if kind == "crit" else "warn", LEFT, y(mark), W - RIGHT, y(mark)))
    # Die Linie bricht ab, wo Messungen fehlen (Lücke grösser als das Dreifache des üblichen Abstands)
    gaps = sorted(b[0] - a[0] for a, b in zip(points, points[1:]))
    usual = gaps[len(gaps) // 2] if gaps else 0
    path, last = [], None
    for at, value in points:
        path.append("{}{:.1f} {:.1f}".format("M" if last is None or (usual and at - last > 3 * usual) else "L", x(at), y(value)))
        last = at
    out.append('<path class="line" d="{}"/>'.format(" ".join(path)))
    if len(points) == 1:
        out.append('<circle class="dot" cx="{:.1f}" cy="{:.1f}" r="3"/>'.format(x(points[0][0]), y(points[0][1])))
    fmt = "%d.%m. %H:%M" if end - start <= 8 * 86400 else "%d.%m.%Y"
    for at, anchor in ((start, "start"), ((start + end) / 2, "middle"), (end, "end")):
        out.append('<text x="{:.1f}" y="{}" text-anchor="{}">{}</text>'.format(
            x(at), H - 7, anchor, datetime.fromtimestamp(at).strftime(fmt)))
    out.append("</svg>")
    return Markup("".join(out))
