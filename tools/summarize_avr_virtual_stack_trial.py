"""Audit the *same* stack-O2 HEX across selected UART/GPIO evidence.

This is a consistency review of diagnostic artifacts, not a helper-cost or
cross-firmware equivalence proof. Missing experiments remain NOT_VERIFIED.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path


def audit(root: Path) -> dict:
    uart = root / 'stack-o2-uart-trial'
    active = root / 'stack-o2-g26'
    if not (uart / 'summary.json').is_file() or not (active / 'fastpath.hex').is_file():
        return {'status': 'not_verified', 'equivalence_proven': False,
                'reason': 'Same variant not measured on both selected workloads'}
    summary = json.loads((uart / 'summary.json').read_text())
    trial = json.loads((uart / 'experiment.json').read_text())
    active_trial = json.loads((active / 'experiment.json').read_text())
    source = json.loads((uart / 'source_identity.json').read_text())
    gpio = json.loads((active / 'assessment.json').read_text())
    product_gpio = json.loads((root / 'terminal-gpio-contract/assessment.json').read_text())
    product = json.loads((root / 'uart-command-latency/summary.json').read_text())['product']
    build = json.loads((root / 'current-candidate/attestation.json').read_text())
    baseline, variant = build['candidate_sha256'], trial['variant_sha256']
    if (trial['status'] != 'built_unverified' or
            active_trial['status'] != 'built_unverified' or
            summary['status'] != 'diagnostic_only' or
            gpio['status'] != 'diagnostic_only' or
            product_gpio['status'] != 'diagnostic_only' or
            summary['equivalence_proven'] is not False or
            summary['full_captured_uart_match'] is not True or
            summary['same_hex_control']['same_hex_exact_repeat'] is not True or
            summary['same_hex_control']['firmware_sha256'] != variant or
            variant == baseline or
            baseline != product['candidate_sha256'] or
            baseline != trial['baseline_sha256'] or
            baseline != active_trial['baseline_sha256'] or
            baseline != summary['baseline_sha256'] or
            variant != summary['variant_sha256'] or
            variant != summary['same_variant_as_active_g26_sha256'] or
            variant != active_trial['variant_sha256'] or
            variant != source['candidate_sha256'] or
            variant != gpio['candidate_sha256'] or
            baseline != product_gpio['candidate_sha256'] or
            hashlib.sha256((active / 'fastpath.hex').read_bytes()).hexdigest() != variant or
            hashlib.sha256((uart / 'fastpath.hex').read_bytes()).hexdigest() != variant or
            hashlib.sha256((uart / 'generated.cpp').read_bytes()).hexdigest() != source['generated_sha256'] or
            set(summary['commands']) != {'I6', 'G5 S1000'} or
            not isinstance(gpio['selected_output_edge_times_within_tolerance'], bool) or
            not all(gpio['sides'][side]['observed'] is True for side in ('original', 'reconstructed'))):
        raise ValueError('Stack-O2 UART/G26 identity or selected I/O anchor not attested')
    def finite(value):
        if type(value) not in (float, int) or not math.isfinite(value) or abs(value) > 300:
            raise ValueError('Non-finite or implausible I/O timestamp')
        return value
    uart_rows = []
    for command in ('I6', 'G5 S1000'):
        row = summary['commands'][command]
        delta = finite(row['variant_minus_product_tx_start_s'])
        gap = finite(row['variant_minus_reference_tx_start_s'])
        if abs(product['candidate_minus_reference_s'][command]['start_ps'] + delta - gap) > 1e-9:
            raise ValueError('Variant UART timing does not reconcile with reference/product')
        uart_rows.append({'command': command, 'variant_minus_product_s': delta,
                          'variant_minus_reference_s': gap})
    active_rows = []
    for index in range(2):
        original = finite(gpio['sides']['original']['transitions'][index]['first_edge_s'])
        candidate = finite(gpio['sides']['reconstructed']['transitions'][index]['first_edge_s'])
        baseline_edge = finite(product_gpio['sides']['reconstructed']['transitions'][index]['first_edge_s'])
        active_rows.append({'variant_minus_product_s': candidate - baseline_edge,
                            'variant_minus_reference_s': candidate - original})
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'baseline_sha256': baseline, 'variant_sha256': variant,
            'uart': uart_rows, 'active_g26': active_rows,
            'selected_gpio_within_tolerance': gpio['selected_output_edge_times_within_tolerance'],
            'scope': 'Same distinct stack-O2 HEX on selected post-ready I6/G5 UART and G26 GPIO; '
                     'same-HEX UART control. Not all-I/O equivalence, helper cost, cause or physical timing.'}
