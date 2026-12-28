"""Review isolated virtual-memory helper trials without inferring causality."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

COMMANDS = ('I6', 'G5 S1000')


def audit(root: Path, *, trial_dir: str = 'mem-read-region-trial') -> dict:
    if trial_dir not in ('mem-read-region-trial', 'mem-write-stack-trial'):
        raise ValueError('Only named isolated virtual-memory trials may be audited')
    base = root / trial_dir
    build = json.loads((root / 'current-candidate/attestation.json').read_text())
    variant = json.loads((base / 'experiment.json').read_text())
    identity = json.loads((base / 'source_identity.json').read_text())
    summary = json.loads((base / 'summary.json').read_text())
    active = json.loads((base / 'active-gpio/summary.json').read_text())
    product = json.loads((root / 'uart-command-latency/summary.json').read_text())['product']
    candidate_sha = build['candidate_sha256']
    variant_sha = variant['variant_sha256']
    source_sha = hashlib.sha256((base / 'generated.cpp').read_bytes()).hexdigest()
    if (variant['status'] != 'built_unverified' or not isinstance(variant.get('change'), str) or
            not variant['change'] or summary['status'] != 'diagnostic_only' or
            active['status'] != 'diagnostic_only' or
            candidate_sha != product['candidate_sha256'] or
            candidate_sha != variant['baseline_sha256'] or
            candidate_sha != summary['baseline_sha256'] or
            candidate_sha != active['baseline_sha256'] or
            variant_sha == candidate_sha or
            variant_sha != identity['candidate_sha256'] or
            variant_sha != summary['variant_sha256'] or
            variant_sha != active['variant_sha256'] or
            source_sha != identity['generated_sha256'] or
            summary['full_captured_uart_match'] is not True or
            active['full_captured_uart_match'] is not True or
            any(row['same_hex_control']['same_hex_exact_repeat'] is not True or
                row['same_hex_control']['firmware_sha256'] != variant_sha
                for row in (summary, active)) or
            set(summary['commands']) != set(COMMANDS) or
            not isinstance(active['selected_gpio_within_tolerance'], bool) or
            len(active['variant_minus_product_selected_edges_s']) != 2 or
            len(active['variant_minus_reference']) != 2):
        raise ValueError('Isolated virtual-memory build/I-O/fixture anchors not attested')
    def _finite(value):
        if type(value) not in (int, float) or not math.isfinite(value) or abs(value) > 300:
            raise ValueError('Invalid relative timestamp')
        return value
    rows = []
    for command in COMMANDS:
        x = summary['commands'][command]
        delta = _finite(x['variant_minus_product_tx_start_s'])
        gap = _finite(x['variant_minus_reference_tx_start_s'])
        baseline = product['candidate_minus_reference_s'][command]['start_ps']
        if abs((baseline + delta) - gap) > 1e-9:
            raise ValueError('Variant/reference UART time arithmetic differs from baseline')
        rows.append({'command': command, 'variant_minus_product_tx_s': delta,
                     'variant_minus_reference_tx_s': gap})
    edges = [_finite(t) for t in active['variant_minus_product_selected_edges_s']]
    ref_edges = [_finite(x['gpio_edge_s']) for x in active['variant_minus_reference']]
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'trial': trial_dir, 'change': variant['change'],
            'baseline_sha256': candidate_sha, 'variant_sha256': variant_sha,
            'full_captured_uart_match': True,
            'same_hex_uart_and_active_gpio_repeat': True,
            'selected_gpio_within_tolerance': active['selected_gpio_within_tolerance'],
            'uart': rows, 'active_g26': {'variant_minus_product_edges_s': edges,
                                       'variant_minus_reference_edges_s': ref_edges},
            'scope': 'One reordered virtual-memory helper on a distinct HEX, post-ready selected '
                     'I6/G5 UART and G26/D38 active GPIO with same-HEX controls. No proof '
                     'of exclusive helper cost, cause, general I/O equivalence or physical timing.'}
