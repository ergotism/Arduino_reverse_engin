# Инвентаризация `tools/` и CI: статус, а не разрешение на удаление

Основной GUI и ядро находятся в `gui/` и `core/`; этот реестр фиксирует **статические ссылки** на каждый из отслеживаемых Python-файлов `tools/` после разделения CI. `CI` = имя файла упомянуто в workflow (в том числе лишь в `paths`); `ядро/GUI` = импорт или строковая ссылка; `инструменты` = ссылка из другого скрипта; `тесты` = ссылка из тестов. Ссылка из `paths` **не означает**, что скрипт исполняется в job. Динамические импорты и вызовы не исключены — `нет ссылок` не означает, что файл можно удалять.

Стабильные процедуры и экспериментальные пробы разделены по назначению, **но не по истинности выводов**. `avr-host-contracts.yml` проверяет регрессии; `simulide-pair-diagnostic.yml` запускает исследовательский two-HEX прогон, а `simulide-saved-evidence-review.yml` повторно читает только ранее сохранённые данные. Ни один зелёный job сам по себе не меняет выбранный продуктовый GPIO/UART `FAIL`.

| Файл | Роль по имени/использованию | CI | Ядро/GUI | Другие tools | Тесты |
|---|---|:---:|:---:|:---:|:---:|
| `tools/analyze_flash_copy_scale.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/assess_convey15_selected_io.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/assess_g26_state_phase.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/assess_terminal_gpio_contract.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/attribute_avr_startup.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/attribute_pc_latency_windows.py` | Диагностический эксперимент/анализ | да | — | да | — |
| `tools/audit_avr_flag_liveness.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/audit_avr_helper_pc_intervals.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/audit_avr_nonhelper_pc_regions.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/audit_avr_register_sharing.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/audit_avr_window_cycle_delta.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/audit_g26_original_ir_visits.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/audit_g26_window_cycle_residual.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/avr_library_fingerprints.py` | Диагностический эксперимент/анализ | да | — | да | — |
| `tools/build_ir_io_candidate.py` | Сборка/проверка | да | — | — | — |
| `tools/collect_avr_hypothesis_evidence.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/compare_avr_startup_attribution.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/compare_indirect_startup.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/compare_simulide_pair.py` | Сборка/проверка | да | — | да | да |
| `tools/diagnose_external_windows.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/install_rizin.py` | Установка | — | да | — | — |
| `tools/measure_avr_helper_entry_pcs.py` | Диагностический эксперимент/анализ | — | — | да | — |
| `tools/measure_uart_response_window.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/measure_uart_rx_irq_window.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_arduino_line_gpio.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_combined_startup.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_copy_block.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_copy_store.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_dead_sreg_capture.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_flash_inline.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_flash_order.py` | Диагностический эксперимент/анализ | — | — | — | да |
| `tools/probe_avr_g26_data_guard_full_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_g26_data_guard_trial.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_mem_read_o2.py` | Диагностический эксперимент/анализ | — | — | да | да |
| `tools/probe_avr_mem_read_o2_trial.py` | Диагностический эксперимент/анализ | — | — | да | да |
| `tools/probe_avr_mem_read_region_order.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_mem_write_stack_order.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_memory_fastpath.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_pc24_atomic_o2.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_pc24_atomic_trial.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_pc24_axis1.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_pc24_fixture.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_pc24_inline_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_pc24_o3_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_post_startup.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_stack8_atomic_fixture.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_stack8_atomic_trial.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_stack8_o3_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_avr_stack_inline.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_avr_virtual_stack_uart.py` | Диагностический эксперимент/анализ | да | — | — | — |
| `tools/probe_avr_whole_o2_trial.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/probe_g26_virtual_state.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/probe_gpio_quiet.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_avr_helper_branch_paths.py` | Диагностический эксперимент/анализ | — | — | — | — |
| `tools/profile_avr_helper_entry_addresses.py` | Диагностический эксперимент/анализ | да | — | — | — |
| `tools/profile_avr_reconstruction.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_g26_hot_function.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_g26_pc_full.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_pc24_o2_g26_pc.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_pc_latency_windows.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/profile_uart_pc_depth.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/profile_uart_pc_full.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/relate_flash_watch_to_io.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/relate_pointer_pc.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/segment_terminal_gpio_latency.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/segment_uart_tx_path.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/select_avr_entry_address_probes.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/select_avr_helper_branches.py` | Диагностический эксперимент/анализ | — | — | да | — |
| `tools/subdivide_pc_latency_windows.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/summarize_avr_entry_address_evidence.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/summarize_avr_mem_read_region_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/summarize_avr_virtual_stack_trial.py` | Диагностический эксперимент/анализ | да | — | — | да |
| `tools/summarize_simulide_baseline.py` | Диагностический эксперимент/анализ | да | — | да | да |
| `tools/verify_asm_before_cpp_io.py` | Сборка/проверка | да | — | — | да |
| `tools/verify_generated_build.py` | Сборка/проверка | да | — | — | да |
| `tools/verify_terminal_draft.py` | Сборка/проверка | да | да | — | — |
| `tools/watch_reference_flash.py` | Диагностический эксперимент/анализ | да | — | — | да |

## Правила сокращения

1. Нельзя удалять `c_skeleton.py`: его офлайн API используется `verify_real_boards.py`, тестами и маркировкой каркаса в GUI. В GUI **нет** кнопки генерации. Перспектива — отдельная читаемая редактируемая основа с явным нефункциональным статусом, не новая прошивка из HEX.
2. Для кандидата на архивирование проверить ссылки из workflows (включая сохранённые артефакты и исторические run IDs), `tools`, `tests`, затем выполнить все относящиеся тесты. В этой ревизии **ни один экспериментальный инструмент не удалён**.
3. Не сливать diagnostic-only проверки с выпускным gate. Для реплея нужны тот же образ, схема, сценарий и проверяемый хеш; для продукта — самостоятельный I/O/timing verdict.
4. `workspace/` теперь локален: тестовый Nano blink проект `mmmm` оставлен на диске, убран только из индекса внешнего Git. Коммиты прошлой истории по-прежнему содержат эти файлы. Если нужен постоянный fixture, создавайте отдельный минимальный синтетический образ с понятной лицензией/происхождением, не копируйте пользовательский дамп назад.
