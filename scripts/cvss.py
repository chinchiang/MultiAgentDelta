#!/usr/bin/env python3
"""VibeSec 確定性 CVSS 計算器（純 Python 標準函式庫，零第三方相依；#474）。

支援版本：
  - CVSS v4.0：Base ＋ Threat（E）＋ Environmental（CR/IR/AR、Modified Base，含 MSI:S／MSA:S）；
    Supplemental metrics 依 FIRST 規格不影響分數。
  - CVSS v3.1：Base（8 個基礎指標）；遇未支援的 Temporal／Environmental 段時拋出
    UnsupportedCVSSError（不靜默忽略、不猜算）。

演算法與 MacroVector 查表依據 FIRST 官方 CVSS v4.0 規格與參考實作
（FIRSTdotorg/cvss-v4-calculator，Copyright FIRST.ORG, Inc., Red Hat, and contributors，
SPDX-License-Identifier: BSD-2-Clause），以及 FIRST CVSS v3.1 規格 §7.1 與 Appendix A。

公開入口：
  score(vector: str) -> float        依 FIRST 規格回傳小數第 1 位分數（0.0–10.0）；不合法拋 ValueError，
                                     v3.1 Temporal／Environmental 拋 UnsupportedCVSSError（ValueError 子類別）
  selftest() -> list[str]            以 FIRST 官方測試向量自我驗證，回傳失敗清單（空 ＝ 通過）

用法：
  python3 scripts/cvss.py selftest
  python3 scripts/cvss.py "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
"""
from __future__ import annotations

import decimal
import math
import sys


class UnsupportedCVSSError(ValueError):
    """向量語法合法，但包含本計算器未支援的區段（例如 CVSS v3.1 Temporal／Environmental）。"""


# ------------------------------------------------------------------ 指標規格
_HLN = ("H", "L", "N")
_XHLN = ("X", "H", "L", "N")

V4_BASE = {
    "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "AT": ("N", "P"),
    "PR": ("N", "L", "H"), "UI": ("N", "P", "A"),
    "VC": _HLN, "VI": _HLN, "VA": _HLN, "SC": _HLN, "SI": _HLN, "SA": _HLN,
}
V4_OPTIONAL = {
    "E": ("X", "A", "P", "U"),
    "CR": ("X", "H", "M", "L"), "IR": ("X", "H", "M", "L"), "AR": ("X", "H", "M", "L"),
    "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MAT": ("X", "N", "P"),
    "MPR": ("X", "N", "L", "H"), "MUI": ("X", "N", "P", "A"),
    "MVC": _XHLN, "MVI": _XHLN, "MVA": _XHLN, "MSC": _XHLN,
    "MSI": ("X", "S", "H", "L", "N"), "MSA": ("X", "S", "H", "L", "N"),
    "S": ("X", "N", "P"), "AU": ("X", "N", "Y"), "R": ("X", "A", "U", "I"),
    "V": ("X", "D", "C"), "RE": ("X", "L", "M", "H"), "U": ("X", "Clear", "Green", "Amber", "Red"),
}
V4_ALLOWED = {**V4_BASE, **V4_OPTIONAL}

V31_BASE = {
    "AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "PR": ("N", "L", "H"),
    "UI": ("N", "R"), "S": ("U", "C"), "C": _HLN, "I": _HLN, "A": _HLN,
}
V31_UNSUPPORTED = {
    "E": ("X", "U", "P", "F", "H"), "RL": ("X", "O", "T", "W", "U"), "RC": ("X", "U", "R", "C"),
    "CR": ("X", "L", "M", "H"), "IR": ("X", "L", "M", "H"), "AR": ("X", "L", "M", "H"),
    "MAV": ("X", "N", "A", "L", "P"), "MAC": ("X", "L", "H"), "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "R"), "MS": ("X", "U", "C"),
    "MC": ("X", "N", "L", "H"), "MI": ("X", "N", "L", "H"), "MA": ("X", "N", "L", "H"),
}

# ------------------------------------------------------------------ CVSS v4.0 查表與常數（FIRST 官方）
# Copyright FIRST, Red Hat, and contributors — SPDX-License-Identifier: BSD-2-Clause
CVSS4_LOOKUP: dict[str, float] = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3,  "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8,  "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3,  "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8,  "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2,  "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9,  "002211": 5.5, "002221": 2.7,
    "010000": 9.9,  "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
    "010100": 9.5,  "010101": 9.1, "010110": 9.0, "010111": 8.3, "010120": 8.4, "010121": 7.1,
    "010200": 9.2,  "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5,  "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
    "011100": 9.2,  "011101": 8.2, "011110": 8.0, "011111": 7.2, "011120": 7.0, "011121": 5.9,
    "011200": 8.4,  "011201": 7.0, "011210": 7.1, "011211": 5.2, "011220": 5.0, "011221": 3.0,
    "012001": 8.6,  "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
    "012201": 6.3,  "012211": 2.9, "012221": 1.7,
    "100000": 9.8,  "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4,  "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7,  "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4,  "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6,  "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2,  "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3,  "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3,  "102211": 2.1, "102221": 1.3,
    "110000": 9.5,  "110001": 9.0, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7.0,
    "110100": 9.0,  "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7,  "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3.0,
    "111000": 8.9,  "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
    "111100": 7.4,  "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1,  "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1,  "112011": 5.9, "112021": 3.0, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3,  "112211": 1.3, "112221": 0.6,
    "200000": 9.3,  "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6,  "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0,  "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5,  "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2,  "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3,  "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4,  "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4,  "202211": 0.9, "202221": 0.4,
    "210000": 8.8,  "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6.0, "210021": 5.0,
    "210100": 7.3,  "210101": 5.5, "210110": 5.9, "210111": 4.0, "210120": 4.1, "210121": 2.0,
    "210200": 5.4,  "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2.0, "210221": 1.1,
    "211000": 7.5,  "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4.0, "211021": 2.1,
    "211100": 6.1,  "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2.0, "211121": 0.9,
    "211200": 4.6,  "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3,  "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
    "212201": 1.0,  "212211": 0.3, "212221": 0.1,
}

_MAX_COMPOSED = {
    "eq1": {
        0: ({"AV": "N", "PR": "N", "UI": "N"},),
        1: ({"AV": "A", "PR": "N", "UI": "N"}, {"AV": "N", "PR": "L", "UI": "N"}, {"AV": "N", "PR": "N", "UI": "P"}),
        2: ({"AV": "P", "PR": "N", "UI": "N"}, {"AV": "A", "PR": "L", "UI": "P"}),
    },
    "eq2": {
        0: ({"AC": "L", "AT": "N"},),
        1: ({"AC": "H", "AT": "N"}, {"AC": "L", "AT": "P"}),
    },
    "eq3eq6": {
        (0, 0): ({"VC": "H", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},),
        (0, 1): (
            {"VC": "H", "VI": "H", "VA": "L", "CR": "M", "IR": "M", "AR": "H"},
            {"VC": "H", "VI": "H", "VA": "H", "CR": "M", "IR": "M", "AR": "M"},
        ),
        (1, 0): (
            {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
            {"VC": "H", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
        ),
        (1, 1): (
            {"VC": "L", "VI": "H", "VA": "L", "CR": "H", "IR": "M", "AR": "H"},
            {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "M", "AR": "M"},
            {"VC": "H", "VI": "L", "VA": "H", "CR": "M", "IR": "H", "AR": "M"},
            {"VC": "H", "VI": "L", "VA": "L", "CR": "M", "IR": "H", "AR": "H"},
            {"VC": "L", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "M"},
        ),
        (2, 1): ({"VC": "L", "VI": "L", "VA": "L", "CR": "H", "IR": "H", "AR": "H"},),
    },
    "eq4": {
        0: ({"SC": "H", "SI": "S", "SA": "S"},),
        1: ({"SC": "H", "SI": "H", "SA": "H"},),
        2: ({"SC": "L", "SI": "L", "SA": "L"},),
    },
}

_MAX_SEVERITY = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10},
    "eq4": {0: 6, 1: 5, 2: 4},
}

# 各指標的嚴重度階層（以整數十分之一表示，避免浮點數誤差影響距離比較）
_LEVELS: dict[str, dict[str, int]] = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}


def _eff(metrics: dict[str, str], name: str) -> str:
    """CVSS v4.0 的有效指標值 m(metric)：未設或 X 時，E → A，CR/IR/AR → H；其餘優先取 M<metric>（非 X）。"""
    if name == "E":
        val = metrics.get("E", "X")
        return "A" if val == "X" else val
    if name in ("CR", "IR", "AR"):
        val = metrics.get(name, "X")
        return "H" if val == "X" else val
    mod = metrics.get("M" + name, "X")
    if mod != "X":
        return mod
    return metrics.get(name, "X")


def macro_vector(metrics: dict[str, str]) -> str:
    """計算 CVSS v4.0 的 6 碼 MacroVector（EQ1–EQ6）。"""
    av, pr, ui = _eff(metrics, "AV"), _eff(metrics, "PR"), _eff(metrics, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    ac, at = _eff(metrics, "AC"), _eff(metrics, "AT")
    eq2 = 0 if (ac == "L" and at == "N") else 1

    vc, vi, va = _eff(metrics, "VC"), _eff(metrics, "VI"), _eff(metrics, "VA")
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2

    sc, si, sa = _eff(metrics, "SC"), _eff(metrics, "SI"), _eff(metrics, "SA")
    if metrics.get("MSI") == "S" or metrics.get("MSA") == "S":
        eq4 = 0
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = 1
    else:
        eq4 = 2

    e = _eff(metrics, "E")
    eq5 = {"A": 0, "P": 1, "U": 2}[e]

    cr, ir, ar = _eff(metrics, "CR"), _eff(metrics, "IR"), _eff(metrics, "AR")
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = 0
    else:
        eq6 = 1

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _round_v40(value: float) -> float:
    """FIRST CVSS v4.0 規格的小數第 1 位四捨五入（round half up，同 JS Math.round(v * 10) / 10）。"""
    if value <= 0.0:
        return 0.0
    if value >= 10.0:
        return 10.0
    # 先以 Decimal 精確表達，再以 ROUND_HALF_UP 取到 0.1
    d = decimal.Decimal(str(round(value, 12)))
    return float(d.quantize(decimal.Decimal("0.1"), rounding=decimal.ROUND_HALF_UP))


def score_v40(metrics: dict[str, str]) -> float:
    """由已驗證的 CVSS v4.0 metrics 字典計算分數（0.0–10.0，小數第 1 位）。"""
    if all(_eff(metrics, m) == "N" for m in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    mv = macro_vector(metrics)
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in mv)
    value = CVSS4_LOOKUP[mv]

    # 1. 各 EQ 的下一個較低 MacroVector 分數
    s_eq1 = CVSS4_LOOKUP.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    s_eq2 = CVSS4_LOOKUP.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    if eq3 == 0 and eq6 == 0:
        s_left = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        s_right = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if s_left is not None and s_right is not None:
            s_eq36 = max(s_left, s_right)
        else:
            s_eq36 = s_left if s_left is not None else s_right
    elif eq3 == 1 and eq6 == 0:
        s_eq36 = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif (eq3, eq6) in ((1, 1), (0, 1)):
        s_eq36 = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    else:
        s_eq36 = None
    s_eq4 = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    s_eq5 = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    # 2. 找出第一個所有指標距離都 >= 0 的代表最高向量，計算各 EQ 距離（以整數十分之一累加）
    eff_vals = {k: _eff(metrics, k) for k in _LEVELS}

    def _find_distance(candidates: tuple[dict[str, str], ...]) -> int:
        for cand in candidates:
            dists = [_LEVELS[k][eff_vals[k]] - _LEVELS[k][v] for k, v in cand.items()]
            if all(d >= 0 for d in dists):
                return sum(dists)
        raise ValueError(f"找不到符合 MacroVector {mv} 的代表向量")

    dist_eq1 = _find_distance(_MAX_COMPOSED["eq1"][eq1])
    dist_eq2 = _find_distance(_MAX_COMPOSED["eq2"][eq2])
    dist_eq36 = _find_distance(_MAX_COMPOSED["eq3eq6"][(eq3, eq6)])
    dist_eq4 = _find_distance(_MAX_COMPOSED["eq4"][eq4])

    # 3. 依比例內插（距離與 maxSeverity 皆為整數十分之一，比值完全相同）
    n_lower = 0
    total_norm = 0.0
    for next_score, dist, max_sev in (
        (s_eq1, dist_eq1, _MAX_SEVERITY["eq1"][eq1]),
        (s_eq2, dist_eq2, _MAX_SEVERITY["eq2"][eq2]),
        (s_eq36, dist_eq36, _MAX_SEVERITY["eq3eq6"][(eq3, eq6)]),
        (s_eq4, dist_eq4, _MAX_SEVERITY["eq4"][eq4]),
    ):
        if next_score is not None:
            n_lower += 1
            total_norm += (value - next_score) * (dist / max_sev)
    if s_eq5 is not None:
        n_lower += 1   # EQ5 的距離固定為 0，但計入分母

    mean_distance = (total_norm / n_lower) if n_lower else 0.0
    return _round_v40(value - mean_distance)


# ------------------------------------------------------------------ CVSS v3.1 Base（FIRST 官方 §7.1 + Appendix A）
_V31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_V31_AC = {"L": 0.77, "H": 0.44}
_V31_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_V31_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_V31_UI = {"N": 0.85, "R": 0.62}
_V31_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}


def _roundup_v31(value: float) -> float:
    """FIRST CVSS v3.1 Specification Appendix A 的 Roundup 實作。"""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score_v31_base(metrics: dict[str, str]) -> float:
    """由已驗證的 CVSS v3.1 Base metrics 字典計算 Base 分數（0.0–10.0）。"""
    scope = metrics["S"]
    pr_table = _V31_PR_C if scope == "C" else _V31_PR_U
    iss = 1.0 - ((1.0 - _V31_CIA[metrics["C"]]) * (1.0 - _V31_CIA[metrics["I"]]) * (1.0 - _V31_CIA[metrics["A"]]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * _V31_AV[metrics["AV"]] * _V31_AC[metrics["AC"]] * pr_table[metrics["PR"]] * _V31_UI[metrics["UI"]]
    if scope == "U":
        return _roundup_v31(min(impact + exploitability, 10.0))
    return _roundup_v31(min(1.08 * (impact + exploitability), 10.0))


# ------------------------------------------------------------------ 公開入口
def _parse_pairs(body: str, version: str, allowed: dict[str, tuple[str, ...]]) -> dict[str, str]:
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        name, sep, val = part.partition(":")
        if not sep or not name:
            raise ValueError(f"CVSS {version} 向量的 {part!r} 不是 metric:值")
        if name not in allowed:
            raise ValueError(f"CVSS {version} 沒有 metric {name}")
        if name in metrics:
            raise ValueError(f"CVSS {version} 的 metric {name} 重複")
        if val not in allowed[name]:
            raise ValueError(f"CVSS {version} 的 {name}:{val} 不是合法值")
        metrics[name] = val
    return metrics


def score(vector: str) -> float:
    """解析 CVSS v4.0 或 v3.1 向量並依 FIRST 官方規格回傳小數第 1 位分數（0.0–10.0）。"""
    if not isinstance(vector, str):
        raise ValueError(f"cvss_vector 必須是字串（得到 {vector!r}）")
    if vector.startswith("CVSS:4.0/"):
        metrics = _parse_pairs(vector[len("CVSS:4.0/"):], "4.0", V4_ALLOWED)
        missing = [m for m in V4_BASE if m not in metrics]
        if missing:
            raise ValueError(f"CVSS 4.0 缺 Base metric：{'、'.join(missing)}")
        return score_v40(metrics)
    if vector.startswith("CVSS:3.1/"):
        metrics = _parse_pairs(vector[len("CVSS:3.1/"):], "3.1", {**V31_BASE, **V31_UNSUPPORTED})
        missing = [m for m in V31_BASE if m not in metrics]
        if missing:
            raise ValueError(f"CVSS 3.1 缺 Base metric：{'、'.join(missing)}")
        extra = [m for m in metrics if m in V31_UNSUPPORTED]
        if extra:
            raise UnsupportedCVSSError(
                f"CVSS 3.1 計算器僅支援 Base metrics，不支援 Temporal／Environmental（{'、'.join(extra)}）"
            )
        return score_v31_base(metrics)
    raise ValueError(f"cvss_vector 開頭不是 CVSS:4.0/ 或 CVSS:3.1/（{vector!r}）")


# ------------------------------------------------------------------ 自我測試（FIRST 官方測試向量）
def selftest() -> list[str]:
    fails: list[str] = []
    # FIRST 官方 CVSS v4.0 測試向量（涵蓋 Base、Threat、Environmental、Safety、零衝擊、全 High）
    v4_cases = [
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 7.1),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 8.9),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L", 8.9),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:L/SA:L/E:U/CR:L/IR:L/AR:M/MAV:L/MAC:L/MAT:P/MPR:N/MUI:A/MVC:H/MVI:H/MVA:N/MSC:N/MSI:S/MSA:N/S:P/AU:Y/R:I/V:D/RE:H/U:Amber", 5.8),
    ]
    # FIRST 官方 CVSS v3.1 Base 測試向量（涵蓋 S:U、S:C、零衝擊、Roundup 邊界）
    v31_cases = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L", 9.9),
    ]
    for vec, want in v4_cases + v31_cases:
        got = score(vec)
        if got != want:
            fails.append(f"{vec}：得到 {got}，應為 {want}")
    # v3.1 Temporal / Environmental 須明確拒絕（UnsupportedCVSSError）
    for vec in ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H"):
        try:
            score(vec)
            fails.append(f"v3.1 未支援區段應拋出 UnsupportedCVSSError：{vec}")
        except UnsupportedCVSSError:
            pass
    return fails


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("cvss selftest ok" if not fails else f"cvss selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    if len(args) == 1:
        try:
            print(f"{score(args[0]):.1f}")
            return 0
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
    print("用法：python3 scripts/cvss.py selftest | <CVSS_VECTOR>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
