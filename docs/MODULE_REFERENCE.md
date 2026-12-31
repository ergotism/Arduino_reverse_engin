# Справочник модулей MCU Reconstruction IDE

<!-- Сгенерировано tools/gen_module_docs.py. Не править вручную: после изменения кода выполните `python tools/gen_module_docs.py` и закоммитьте результат. -->

Покрытие: `main.py`, пакеты `core/`, `gui/`, `tools/` — модулей: 143. По каждому модулю: докстринг, константы верхнего уровня, классы с методами и функции с сигнатурами. Человеческое руководство — в [мануале](MANUAL.md); здесь — только структура кода, без интерпретаций.

## `core`

## `core.address_map`

> Модуль:
> Карта адресов: функция оригинала -> артефакты кандидата и вердикты по слоям.
>
> Сводит в одну таблицу то, что иначе размазано по отчётам стадий: для каждой
> функции IR-программы — диапазон её адресов, вызывающих/вызываемых, статус
> строгого лифтинга, провенанс тела в merged-программе, агрегат SMT-вердиктов
> по блокам, вердикт хост-дифференциала (DREAD-2, включая I/O-события) и роль
> функции в готовом скетче. Итоговый вердикт строки считается консервативно:
> FAIL — если хоть один слой опроверг; PASS — только если дифференциал PASS,
> SMT не опроверг ни одного блока и тело присутствует в merged; всё остальное
> NOT_VERIFIED с причинами. Карта регистрируется в реестре артефактов с
> входами стадий, поэтому правка кода/HEX делает её STALE автоматически.

Константы модуля: `ADDRESS_MAP_SCHEMA = 'address-map/1'`

### Функция `_hx(value: Any) -> Optional[int]`

### Функция `_hex4(addr: int) -> str`

### Функция `build_address_map(program, *, strict_statuses=None, provenance=None, smt_blocks=None, dread=None, sketch=None) -> dict[str, Any]`

Собрать карту адресов из IR-программы и отчётов стадий (все опциональны).

## `core.ai`

## `core.ai.ai_orchestrator`

Константы модуля: `PROVIDER_ENV_KEYS = {'anthropic': 'ANTHROPIC_API_KEY', 'deepseek': 'DEEPSEEK_API_KEY', 'offline':…`, `_DEFAULT_OLLAMA_BASE = 'http://localhost:11434'`

### Класс `VariableAnnotation(BaseModel)`

### Класс `VulnerabilityFinding(BaseModel)`

### Класс `FunctionAnnotationResult(BaseModel)`

#### Метод `_coerce_variables(cls, v: Any) -> list[Any]`

#### Метод `_coerce_bugs(cls, v: Any) -> list[Any]`

### Класс `GlobalVariableInfo(BaseModel)`

### Класс `CppReconstructionResult(BaseModel)`

#### Метод `_coerce_globals(cls, v: Any) -> list[Any]`

#### Метод `_coerce_peripherals(cls, v: Any) -> list[str]`

### Функция `render_template(template: str, mapping: dict[str, str]) -> str`

Однопроходная подстановка плейсхолдеров (исключает повторную инъекцию токенов).

### Функция `is_loopback_url(url: str) -> bool`

Возвращает True, если URL указывает строго на локальный loopback-хост.

### Функция `resolve_litellm_model(provider: str, model_name: str) -> str`

Добавляет корректный префикс провайдера для LiteLLM, если он не указан.

### Функция `_extract_json_payload(raw_text: str) -> dict[str, Any]`

Извлекает JSON-объект из ответа модели (поддерживает markdown-блоки и текст вокруг).

### Функция `_topological_sort_bottom_up(functions: list[dict[str, Any]]) -> list[dict[str, Any]]`

Сортирует функции снизу вверх (листья первыми), устойчиво к циклам и рекурсии.

### Функция `format_annotations_summary(annotated_functions: list[dict[str, Any]]) -> str`

Формирует читаемую сводку аннотаций функций и переменных для UI (plain text).

### Класс `AIOrchestrator`

#### Метод `__init__(self, api_key: str | None=None, model_name: str='gpt-4o-mini', custom_api_base: str | None=None, provider: str='openai', local_only: bool=False, timeout: float=60.0)`

#### Метод `_validate_endpoint_policy(self) -> None`

Проверяет режим offline, политику local_only и запрет открытого HTTP с ключом.

#### Метод `_build_completion_kwargs(self, system_prompt: str, user_prompt: str) -> dict[str, Any]`

#### Метод `_call_llm_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]`

#### Метод `extract_function_asm(full_asm: str, func_name: str, known_function_names: Iterable[str] | None=None) -> str`

Извлекает тело функции по метке; возвращает пустую строку, если метка не найдена.

#### Метод `annotate_function(self, func_meta: dict[str, Any], full_asm: str, mcu_type: str='atmega328p', known_callees: dict[str, str] | None=None, known_function_names: Iterable[str] | None=None) -> dict[str, Any]`

#### Метод `_compact_annotated_entry(entry: dict[str, Any], max_asm_chars: int=8000) -> dict[str, Any]`

Возвращает копию записи функции с безопасно усечённым `annotated_asm`.

#### Метод `_merge_cpp_chunks(chunk_results: list[dict[str, Any]]) -> dict[str, Any]`

Склеивает результаты синтеза C/C++ из нескольких батчей с дедупликацией #include.

#### Метод `reconstruct_cpp_project(self, annotated_functions: list[dict[str, Any]], mcu_type: str='atmega328p', max_prompt_chars: int=24000) -> dict[str, Any]`

#### Метод `full_ai_pipeline(self, disasm_result: dict[str, Any], mcu_type: str='atmega328p') -> dict[str, Any]`

## `core.ai.firmware_agent`

> Модуль:
> Отдельный внутренний AI-агент анализа прошивок (FirmwareAgent).
>
> Работает поверх `AnalysisDB` и `AgentToolRegistry`, повторно используя политику
> безопасности `AIOrchestrator` (`local_only`, loopback, запрет HTTP с ключом наружу,
> строгая изоляция API-ключей по провайдерам).
>
> Особенности:
> - Все изменения одного запуска объединяются в ОДНУ транзакцию `AnalysisDB`
>   (откат всего запуска одним `undo()`).
> - Запись возможна строго в слой `'ai'`; режим `read_only=True` скрывает и блокирует
>   все write-инструменты.
> - Поддерживает два режима вызова инструментов:
>   * `native_tools` — стандартный `tools=` API через LiteLLM (OpenAI, Anthropic, DeepSeek, Ollama);
>   * `json_loop` — универсальный JSON-цикл для локальных моделей без нативного tool calling;
>   * `auto` — `native_tools` с автоматическим fallback в `json_loop` (для Ollama — `json_loop` при ошибке).

Константы модуля: `_MAX_HISTORY_TURNS = 10`, `_MAX_HISTORY_CHARS = 16000`

### Класс `ProposedChange`

Одно предложенное агентом изменение (для окна Review & Diff).

### Функция `_extract_proposed_changes(records: List[ToolCallRecord]) -> List[ProposedChange]`

### Функция `apply_proposed_changes(db: AnalysisDB, changes: List[ProposedChange], *, target_layer: AnnotationLayer='ai', label: str='AI Agent (reviewed)', author: str='FirmwareAgent', registry: Optional[AgentToolRegistry]=None) -> Dict[str, Any]`

Применяет только выбранные пользователем `ProposedChange` в одной транзакции `AnalysisDB`. Если `target_layer == "user"`, подтверждённые символы дополнительно повышаются в слой `user`.

### Функция `_trim_history(history: Optional[List[Dict[str, str]]], max_turns: int=_MAX_HISTORY_TURNS, max_chars: int=_MAX_HISTORY_CHARS) -> List[Dict[str, str]]`

Оставляет только валидные user/assistant сообщения в пределах лимита turns и символов.

### Класс `AgentRunResult`

Итоговый отчёт выполнения одной задачи внутреннего AI-агента.

#### Метод `format_trace(self) -> str`

### Класс `FirmwareAgent`

Внутренний tool-calling агент для анализа, комментирования и переименования прошивок.

#### Метод `__init__(self, orchestrator: AIOrchestrator, registry: Optional[AgentToolRegistry]=None, *, max_steps: int=12, max_tool_calls_per_step: int=8, mode: AgentMode='auto', completion_fn: Optional[Callable[..., Any]]=None)`

#### Метод `_get_completion_fn(self) -> Callable[..., Any]`

#### Метод `_build_base_kwargs(self, messages: List[Dict[str, Any]]) -> Dict[str, Any]`

#### Метод `run(self, goal: str, *, db: AnalysisDB, raw_asm: str='', cpp_code: str='', mcu_type: Optional[str]=None, read_only: bool=False, inspector: Any=None, conversation_history: Optional[List[Dict[str, str]]]=None, cancel_check: Optional[Callable[[], bool]]=None, on_event: Optional[Callable[[str], None]]=None) -> AgentRunResult`

Выполняет пользовательский запрос внутри одной транзакции AnalysisDB.

#### Метод `_select_mode(self) -> str`

#### Метод `_run_native_loop(self, ctx: AgentContext, goal: str, prior_history: List[Dict[str, str]], records: List[ToolCallRecord], cancel_check: Optional[Callable[[], bool]], on_event: Optional[Callable[[str], None]]) -> AgentRunResult`

#### Метод `_run_json_loop(self, ctx: AgentContext, goal: str, prior_history: List[Dict[str, str]], records: List[ToolCallRecord], cancel_check: Optional[Callable[[], bool]], on_event: Optional[Callable[[str], None]]) -> AgentRunResult`

### Функция `_looks_like_unsupported_tools_error(exc: Exception) -> bool`

## `core.ai.prompts`

Константы модуля: `SYSTEM_PROMPT_ASM_ANNOTATOR = 'You are a Principal Embedded Reverse Engineer and Hardware Security Auditor …`, `_ARCH_CPP_GUIDELINES = {'arm': 'Target is 32-bit ARM Cortex-M (Thumb-2). Do NOT include <avr/io.h>. …`, `SYSTEM_PROMPT_CPP_RECONSTRUCTOR = 'You are a Senior Embedded C/C++ Firmware Developer.\n\nSECURITY RULE:\nAll a…`, `USER_PROMPT_ANNOTATE_TEMPLATE = 'Target Architecture: __MCU_ARCH__ (__MCU_NAME__)\nFunction Name: __FUNC_NAME…`, `USER_PROMPT_CPP_SYNTHESIS_TEMPLATE = 'Target Architecture: __MCU_ARCH__ (__MCU_NAME__)\n__CHUNK_NOTE__Reconstruct …`, `SYSTEM_PROMPT_FIRMWARE_AGENT = 'You are the internal Firmware Analysis Agent inside MCU Reconstruction IDE.\…`

### Функция `get_arch_cpp_guidelines(architecture: str, mcu_name: str='') -> str`

Возвращает архитектурно-специфичные рекомендации для синтеза C/C++.

## `core.ai.tools`

> Модуль:
> Реестр инструментов (tools) для отдельного внутреннего AI-агента анализа прошивок.
>
> Все write-инструменты:
> - валидируют аргументы через Pydantic v2;
> - жёстко фиксируют слой `layer="ai"` (пользовательские и импортированные аннотации защищены);
> - не обращаются к файловой системе, subprocess, сети или виджетам GUI.

Константы модуля: `_MAX_TOOL_OUTPUT_CHARS = 12000`

### Класс `AgentContext`

Изолированный контекст выполнения внутреннего AI-агента.

### Класс `ToolCallRecord`

Запись одного вызова инструмента в трассе запуска агента.

### Класс `AgentTool`

#### Метод `to_openai_schema(self) -> Dict[str, Any]`

### Класс `ListFunctionsArgs(BaseModel)`

### Класс `GetFunctionAsmArgs(BaseModel)`

### Класс `SearchAsmArgs(BaseModel)`

### Класс `GetXrefsArgs(BaseModel)`

### Класс `GetAnnotationsArgs(BaseModel)`

### Класс `GetMcuInfoArgs(BaseModel)`

### Класс `ListStringsArgs(BaseModel)`

### Класс `ReadBytesArgs(BaseModel)`

### Класс `RenameFunctionArgs(BaseModel)`

### Класс `RenameVariableArgs(BaseModel)`

### Класс `SetCommentArgs(BaseModel)`

### Класс `SetFunctionSummaryArgs(BaseModel)`

### Класс `AddFindingArgs(BaseModel)`

### Класс `DefineTypeArgs(BaseModel)`

### Функция `_resolve_fn_address(db: AnalysisDB, address_or_name: str) -> str`

### Функция `_tool_list_functions(ctx: AgentContext, args: ListFunctionsArgs) -> Dict[str, Any]`

### Функция `_tool_get_function_asm(ctx: AgentContext, args: GetFunctionAsmArgs) -> Dict[str, Any]`

### Функция `_tool_search_asm(ctx: AgentContext, args: SearchAsmArgs) -> Dict[str, Any]`

### Функция `_tool_get_xrefs(ctx: AgentContext, args: GetXrefsArgs) -> Dict[str, Any]`

### Функция `_tool_get_annotations(ctx: AgentContext, args: GetAnnotationsArgs) -> Dict[str, Any]`

### Функция `_tool_get_mcu_info(ctx: AgentContext, args: GetMcuInfoArgs) -> Dict[str, Any]`

### Функция `_tool_list_strings(ctx: AgentContext, args: ListStringsArgs) -> Dict[str, Any]`

### Функция `_tool_read_bytes(ctx: AgentContext, args: ReadBytesArgs) -> Dict[str, Any]`

### Функция `_tool_rename_function(ctx: AgentContext, args: RenameFunctionArgs) -> Dict[str, Any]`

### Функция `_tool_rename_variable(ctx: AgentContext, args: RenameVariableArgs) -> Dict[str, Any]`

### Функция `_tool_set_comment(ctx: AgentContext, args: SetCommentArgs) -> Dict[str, Any]`

### Функция `_tool_set_function_summary(ctx: AgentContext, args: SetFunctionSummaryArgs) -> Dict[str, Any]`

### Функция `_tool_add_finding(ctx: AgentContext, args: AddFindingArgs) -> Dict[str, Any]`

### Функция `_tool_define_type(ctx: AgentContext, args: DefineTypeArgs) -> Dict[str, Any]`

### Класс `AgentToolRegistry`

Хранилище и диспетчер инструментов внутреннего AI-агента.

#### Метод `__init__(self) -> None`

#### Метод `register(self, tool: AgentTool) -> None`

#### Метод `get(self, name: str) -> Optional[AgentTool]`

#### Метод `list_tools(self, *, read_only: bool=False) -> List[AgentTool]`

#### Метод `to_openai_schemas(self, *, read_only: bool=False) -> List[Dict[str, Any]]`

#### Метод `describe_for_json_prompt(self, *, read_only: bool=False) -> str`

#### Метод `execute(self, ctx: AgentContext, name: str, raw_arguments: Any, *, step: int=0) -> Tuple[ToolCallRecord, str]`

Валидирует и выполняет один вызов инструмента; возвращает `(record, serialized_json)`.

### Функция `_snapshot_before_write(ctx: AgentContext, name: str, args: BaseModel) -> tuple[str, str, str]`

Снимает текущее активное значение до записи (для отображения Было -> Стало в ревью).

### Функция `_snapshot_after_write(name: str, args: Dict[str, Any], data: Dict[str, Any]) -> tuple[str, str, str]`

### Функция `_summarize_tool_result(name: str, args: Dict[str, Any], data: Dict[str, Any]) -> str`

### Функция `build_default_registry() -> AgentToolRegistry`

Создаёт стандартный реестр инструментов внутреннего AI-агента.

## `core.analysis`

> Модуль:
> Постоянная база анализа прошивок (IR), слои аннотаций, статический анализ и чанкинг.

## `core.analysis.analysis_db`

> Модуль:
> Постоянная база анализа прошивки (AnalysisDB / IR) со слоями аннотаций и Undo/Redo.
>
> Приоритет слоёв (от высшего к низшему):
>     user > imported > ai > auto > исходное имя / значение
>
> Внутренний AI-агент пишет строго в слой "ai" и никогда не перезаписывает
> ручную разметку пользователя ("user") или импортированные символы ("imported").
> Поддерживаются транзакции: весь запуск AI-агента откатывается одним `undo()`.

Константы модуля: `LAYER_PRIORITY = ('user', 'imported', 'ai', 'auto')`, `SCHEMA_VERSION = 1`, `DEFAULT_MAX_HISTORY = 200`

### Функция `_utc_now_iso() -> str`

### Функция `normalize_address(addr: int | str) -> Tuple[int, str]`

Приводит адрес (`0x10`, `'10'`, `16`) к `(int, '0x0010')` (или шире для >16 бит).

### Функция `is_valid_identifier(name: str, *, allow_registers: bool=False) -> bool`

Проверяет, что имя является безопасным идентификатором C/ASM.

### Функция `_validate_layer(layer: str) -> AnnotationLayer`

### Функция `_sanitize_comment_text(text: str, multiline: bool) -> str`

### Класс `LayeredValue(BaseModel)`

### Класс `FunctionRecord(BaseModel)`

### Класс `SymbolAnnotation(BaseModel)`

### Класс `CommentEntry(BaseModel)`

### Класс `FindingRecord(BaseModel)`

### Класс `MemoryRegion(BaseModel)`

### Класс `DataTypeRecord(BaseModel)`

### Класс `_MutationOp(BaseModel)`

Атомарная обратимая операция над одной коллекцией БД.

### Класс `TransactionRecord(BaseModel)`

Одна единица Undo/Redo (ручная правка или целый запуск AI-агента).

### Функция `_resolve_layers(layers: Dict[str, LayeredValue], *, hidden_layers: Iterable[str]=(), verbosity: Optional[CommentVerbosity]=None) -> Tuple[Optional[LayeredValue], Optional[AnnotationLayer]]`

Возвращает (победивший LayeredValue, слой) по приоритету user > imported > ai > auto.

### Функция `_without_timestamps(value: Any) -> Any`

### Функция `_compact_ops(ops: List[_MutationOp]) -> List[_MutationOp]`

Объединяет повторные изменения одного объекта внутри транзакции.

### Класс `_TransactionContext`

#### Метод `__init__(self, db: 'AnalysisDB', label: str, layer: AnnotationLayer='user')`

#### Метод `__enter__(self) -> str`

#### Метод `__exit__(self, exc_type, _exc, _tb) -> Literal[False]`

### Класс `AnalysisDB`

Персистентная база знаний о прошивке для IDE и внутреннего AI-агента.

#### Метод `__init__(self, mcu_type: str='atmega328p', architecture: str='avr', firmware_sha256: str='', max_history: int=DEFAULT_MAX_HISTORY)`

#### Метод `transaction(self, label: str, layer: AnnotationLayer='user') -> _TransactionContext`

#### Метод `begin_transaction(self, label: str, layer: AnnotationLayer='user') -> str`

#### Метод `commit_transaction(self) -> Optional[TransactionRecord]`

#### Метод `rollback_transaction(self) -> None`

#### Метод `can_undo(self) -> bool`

#### Метод `can_redo(self) -> bool`

#### Метод `history_summary(self, limit: int=20) -> List[Dict[str, Any]]`

#### Метод `undo(self) -> Optional[Dict[str, Any]]`

Откатывает последнюю завершённую транзакцию (в т.ч. целый запуск AI-агента).

#### Метод `redo(self) -> Optional[Dict[str, Any]]`

Повторяет последнюю отменённую транзакцию.

#### Метод `_get_collection_and_model(self, collection: str)`

#### Метод `_apply_raw(self, collection: str, key: str, payload: Optional[Dict[str, Any]]) -> None`

#### Метод `_mutate(self, collection: Literal['functions', 'symbols', 'comments', 'findings', 'data_types', 'regions'], key: str, new_obj: Optional[BaseModel], label: str, layer: AnnotationLayer='user') -> bool`

#### Метод `sync_from_disassembly(self, disasm_meta: Dict[str, Any], mcu_type: Optional[str]=None, architecture: Optional[str]=None, firmware_sha256: Optional[str]=None, record_history: bool=False) -> int`

Обновляет таблицу функций и сегментов из результата `backend.disassemble()`. Существующие слои аннотаций (`user` / `imported` / `ai`) полностью сохраняются.

#### Метод `import_orchestrator_annotations(self, annotated_functions: Iterable[Dict[str, Any]], author: str='AIOrchestrator') -> Dict[str, int]`

Импортирует результаты `AIOrchestrator.full_ai_pipeline()` в слой 'ai' одной транзакцией.

#### Метод `find_function(self, identifier: int | str) -> Optional[FunctionRecord]`

Ищет функцию по адресу, исходному имени или текущему переименованному имени.

#### Метод `resolve_function_name(self, address: int | str, *, hidden_layers: Iterable[str]=()) -> Dict[str, Any]`

#### Метод `resolve_symbol(self, key: str, *, hidden_layers: Iterable[str]=()) -> Optional[Dict[str, Any]]`

#### Метод `resolve_comment(self, address: int | str, kind: CommentKind='eol', *, verbosity: Optional[CommentVerbosity]=None, hidden_layers: Iterable[str]=()) -> Optional[Dict[str, Any]]`

#### Метод `list_resolved_symbols(self) -> List[Dict[str, Any]]`

#### Метод `resolve_function_prototype(self, address: int | str, *, hidden_layers: Iterable[str]=()) -> Optional[Dict[str, Any]]`

Возвращает эффективный прототип функции и его слой (или None).

#### Метод `list_resolved_types(self, *, hidden_layers: Iterable[str]=()) -> List[Dict[str, Any]]`

Возвращает список эффективных определений типов/структур с учётом приоритета слоёв.

#### Метод `list_findings(self, status: Optional[FindingStatus]=None) -> List[Dict[str, Any]]`

#### Метод `set_function_name(self, address: int | str, new_name: str, *, layer: AnnotationLayer='user', author: str='', rationale: str='', confidence: Optional[float]=None) -> Dict[str, Any]`

#### Метод `set_variable_name(self, address_or_reg: str, new_name: str, *, scope: str='', kind: SymbolKind='variable', var_type: str='', layer: AnnotationLayer='user', author: str='', rationale: str='', confidence: Optional[float]=None) -> Dict[str, Any]`

#### Метод `set_comment(self, address: int | str, text: str, *, kind: CommentKind='eol', layer: AnnotationLayer='user', author: str='', rationale: str='', verbosity: CommentVerbosity='compact') -> Dict[str, Any]`

#### Метод `delete_comment(self, address: int | str, *, kind: CommentKind='eol', layer: AnnotationLayer='user') -> bool`

Удаляет комментарий указанного слоя на адресе (если слоёв не осталось — удаляет запись).

#### Метод `set_function_summary(self, address: int | str, summary: str, *, prototype: str='', tags: Optional[Iterable[str]]=None, layer: AnnotationLayer='user', author: str='') -> Dict[str, Any]`

#### Метод `add_finding(self, address: str, severity: FindingSeverity, category: str, description: str, *, layer: AnnotationLayer='ai') -> Dict[str, Any]`

#### Метод `define_type(self, name: str, definition: str, *, layer: AnnotationLayer='user', author: str='', rationale: str='') -> Dict[str, Any]`

#### Метод `clear_layer(self, layer: AnnotationLayer) -> int`

Удаляет все записи указанного слоя (удобно для чистого перезапуска 'auto').

#### Метод `set_xrefs(self, xrefs_map: Dict[str, List[Dict[str, Any]]]) -> None`

Заменяет карту перекрёстных ссылок (target_addr_hex -> список ссылок).

#### Метод `get_xrefs(self, address: int | str) -> List[Dict[str, Any]]`

Возвращает входящие перекрёстные ссылки на указанный адрес.

#### Метод `toggle_bookmark(self, address: int | str) -> bool`

Переключает закладку на адресе. Возвращает True, если закладка добавлена.

#### Метод `has_bookmark(self, address: int | str) -> bool`

#### Метод `list_bookmarks(self) -> List[str]`

#### Метод `promote_symbol(self, symbol_key: str, from_layer: Optional[AnnotationLayer]=None, to_layer: AnnotationLayer='user') -> Dict[str, Any]`

Подтверждает предложение из слоя `from_layer` (по умолчанию первый из ai/auto/imported), копируя в `to_layer`.

#### Метод `render_annotated_asm(self, raw_asm: str, *, verbosity: CommentVerbosity='compact', substitute_operands: bool=False, hidden_layers: Iterable[str]=(), io_register_map: Optional[Dict[int, str]]=None, mem_register_map: Optional[Dict[int, str]]=None) -> str`

Возвращает отображаемый ASM с добавленными комментариями и заголовками функций из активных слоёв (`user > imported > ai > auto`). При `substitute_operands=True` визуально заменяет числовые адреса SFR/SRAM и метки `sub_XXXX` в операндах на их имена (исходный `firmware.asm` не изменяется).

#### Метод `export_renamed_asm(self, raw_asm: str) -> Tuple[str, Dict[str, str]]`

Безопасно подставляет переименованные имена функций вместо `sub_XXXX` (только при отсутствии коллизий с существующими метками и между собой). Возвращает `(new_asm, applied_mapping)`.

#### Метод `to_dict(self) -> Dict[str, Any]`

#### Метод `from_dict(cls, data: Dict[str, Any]) -> 'AnalysisDB'`

#### Метод `save(self, path: str | Path) -> Path`

Атомарно сохраняет базу анализа в JSON-файл.

#### Метод `load(cls, path: str | Path) -> 'AnalysisDB'`

## `core.analysis.arduino_emitter`

> Модуль:
> Arduino-emitter: EvidenceBundle -> `.ino` (+ native `.cpp` рядом).
>
> Жёсткие правила (fail-closed):
> - API-вызовы генерируются **только** по доказанным записям evidence
>   (`user/imported/fingerprint/pattern/pin_explorer`). `hint`/`conflict` —
>   никогда: вместо вызова в коде остаётся `TODO` с адресом и причиной.
> - `.ino` без доказанного Arduino Core не выдумывается: нужен явный
>   `wrap_without_core=True` (действие пользователя в GUI), и тогда шапка
>   честно предупреждает, что поведение чужого `main` не перенесено.
> - Тело `loop()` генератор за пользователя не придумывает: в v1 там `TODO`
>   со списком адресов функций (с native-статусами лифтера, где доступны)
>   и указанием IR/native-артефактов. Поэтому статус почти всегда `PARTIAL` —
>   это кандидат для доработки и проверки в SimulIDE, а не «готовый скетч».
> - Детерминированность: в теле кода нет временных меток; метки — только
>   в манифестах сборки.

Константы модуля: `EMITTER_GENERATOR = 'arduino_emitter'`, `EMITTER_GENERATOR_VERSION = '1'`, `SKETCH_CANDIDATE_MARKER = '// RECONSTRUCTION_STATUS: OFFLINE_SKETCH_CANDIDATE'`, `SKETCH_PARTIAL_MARKER = '// RECONSTRUCTION_STATUS: PARTIAL_SKETCH'`, `NATIVE_PARTIAL_MARKER = '// RECONSTRUCTION_STATUS: PARTIAL_NATIVE_CPP'`, `_ANALOG_INPUT_COUNTS = {'atmega1280': 8, 'atmega168p': 6, 'atmega2560': 16, 'atmega328p': 6}`

### Класс `SketchEmitResult`

### Функция `_as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle`

### Функция `_pin_arg(call: Mapping[str, Any], mcu: str='') -> str | None`

Аргумент пина для Arduino API: цифровой номер или A<канал>; иначе None.

### Функция `is_sketch_source(code: str) -> bool`

### Функция `emit_sketch(evidence: EvidenceBundle | Mapping[str, Any], *, project_name: str='sketch', board_id: str='', fqbn: str='', wrap_without_core: bool=False, program: Any=None) -> SketchEmitResult`

Генерирует `.ino` и `native.cpp` строго по доказательствам.

## `core.analysis.arduino_evidence`

> Модуль:
> EvidenceBundle: доказательства до кода.
>
> Единый сериализуемый вход генераторов. Собирает уже существующие результаты
> (IR-программа, pin-анализ, сигнатуры, строки, доверенные имена функций)
> в один объект с уровнями достоверности и явными конфликтами:
>
>     user/imported > fingerprint > pattern/pin_explorer > hint
>
> Конфликт старших уровней помечается `conflict` и не идёт в API-подстановку.
> Генератор никогда не работает с ASM напрямую и не угадывает API по одному
> лишь обращению к SFR: `Serial.begin` требует доказанного UBRR, `pinMode` —
> pin-анализа платы, `millis` — сигнатуры/доверенного имени.
>
> Qt-независимый модуль.

Константы модуля: `EVIDENCE_SCHEMA = 1`, `EVIDENCE_GENERATOR = 'arduino_evidence'`, `EVIDENCE_GENERATOR_VERSION = '1'`, `CERT_USER = 'user'`, `CERT_IMPORTED = 'imported'`, `CERT_FINGERPRINT = 'fingerprint'`, `CERT_PATTERN = 'pattern'`, `CERT_PIN_EXPLORER = 'pin_explorer'`, `CERT_HINT = 'hint'`, `CERT_CONFLICT = 'conflict'`, `_STD_BAUDS = (300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 38400, 57600, 115200,…`, `_UBRR0L = 197`, `_UBRR0H = 196`, `_UCSR0A = 192`, `_DETECTOR_REG_NAMES = ('SPCR', 'SPSR', 'SPDR', 'TWBR', 'TWSR', 'TWDR', 'TWCR', 'TCCR2A', 'TCCR2B', …`, `_SPSR_SPI2X = 0`, `_TWCR_TWEN = 2`, `_TIMSK_OCIE = 1`, `_SERVO_CONSTANTS = (544, 2400, 20000)`, `_WRITE_FIRST_OP = {'adc', 'add', 'and', 'asr', 'clr', 'com', 'dec', 'eor', 'fmul', 'fmuls', 'fm…`, `_EXTINT_MODES = {0: 'LOW', 1: 'CHANGE', 2: 'FALLING', 3: 'RISING'}`, `_CATALOG_NEAR_JACCARD = 0.8`, `_CATALOG_MIN_INSNS = 5`, `_PULSEIN_DEFAULT_TIMEOUT = 1000000`

### Функция `_hex(address: int) -> str`

### Функция `_nearest_std_baud(baud: float) -> Optional[int]`

### Функция `_parse_number(token: str) -> Optional[int]`

### Функция `_reg_num(token: str) -> Optional[int]`

### Функция `scan_ubrr_baud(program: IRProgram) -> list[dict[str, Any]]`

Линейный скан констант UBRR0 по функциям IR.

### Функция `_detector_register_maps(mcu_type: str) -> tuple[dict[int, str], dict[int, str]]`

(data_addr -> имя, io_addr -> имя) только для целевых регистров детекторов.

### Функция `_scan_register_detectors(program: IRProgram) -> tuple[list[dict[str, Any]], dict[str, Any]]`

Линейный проход по функциям (в духе `scan_ubrr_baud`): события записей в целевые SFR. Отслеживаются ldi/mov-константы и известные биты регистров (sbi/cbi, in→sbr/cbr/andi→out); вызовы сбрасывают знания. Запись через указатель (`std`) доказательством не считается.

### Функция `_vector_handler_entry(program: IRProgram, name: str) -> Optional[str]`

### Функция `_detect_spi(events: list[dict[str, Any]]) -> Optional[dict[str, Any]]`

### Функция `_detect_wire(events: list[dict[str, Any]], f_cpu: int) -> Optional[dict[str, Any]]`

### Функция `_detect_eeprom(events: list[dict[str, Any]]) -> list[dict[str, Any]]`

Операции EEPROM в порядке следования событий (состояние — по функциям).

### Функция `_handler_toggles_pin(program: IRProgram, handler_hex: str) -> bool`

ISR дёргает пин: внутри обработчика есть вызов (digitalWrite у tone()) или прямая запись в PORTx. Периодический тик-счётчик без этого — не tone.

### Функция `_detect_tone(events: list[dict[str, Any]], program: IRProgram) -> Optional[dict[str, Any]]`

Отпечаток-подсказка tone(): одна функция настраивает Timer2 (CTC без toggle COM2A), OCR2A и включает OCIE2A; обработчик TIMER2_COMPA дёргает пин. Без компиляторных проб это только hint — вызов из него не генерируется.

### Функция `_detect_servo(events: list[dict[str, Any]], program: IRProgram, u16: Mapping[int, str]) -> Optional[dict[str, Any]]`

Отпечаток Servo (AVR): Timer1 с COMPA-прерыванием и кламп-константы 544/2400 (DEFAULT_MIN/MAX_PULSE библиотеки Servo).

### Функция `_detect_attach_interrupt(events: list[dict[str, Any]], program: IRProgram) -> list[dict[str, Any]]`

attachInterrupt: EIMSK включает INTn, EICR задаёт режим, вектор INTn занят.

### Функция `_index_probe_catalog(catalog: Mapping[str, Any]) -> tuple[dict[str, list[tuple[str, str]]], dict[tuple[str, str], list[list[str]]]]`

Индексы каталога: digest -> [(api, symbol)], (api, symbol) -> токены по платам.

### Функция `_load_probe_catalog(path: Optional[Any]=None) -> dict[str, Any]`

Каталог с диска (кэш по пути); нет файла или битый JSON -> пустой каталог.

### Функция `_catalog_function_tokens(program: IRProgram, entry: int) -> tuple[list[str], str]`

Токены и дайджест функции ровно тем нормализатором, что строил каталог (firmware_diff._norm_asm_insn + sha256[:20] от join токенов).

### Функция `_detect_catalog(program: IRProgram, catalog: Mapping[str, Any]) -> list[dict[str, Any]]`

Совпадения функций прошивки с пробами: exact -> fingerprint, иначе близость Jaccard биграмм >= 0.80 (и >= 5 инструкций) -> hint.

### Функция `_catalog_call_sites(program: IRProgram) -> list[dict[str, Any]]`

Прямые вызовы с доказанными константами аргументов: линейный проход по функциям (ldi/clr/ser/mov; знания сбрасываются на любом вызове).

### Функция `_abi_timeout(regs: Mapping[int, int]) -> Optional[int]`

unsigned long аргумент pulseIn/pulseInLong: пары регистров идут ниспадающе (r24, r22, ...), четырёхбайтный аргумент занимает две младшие пары, младший байт — в младшем регистре младшей пары: r18..r21 = байты 0..3. Тем же правилом в ядре 1.8.8 лежит maxloops у countPulseASM (r16..r19 после трёх байтовых аргументов, wiring_pulse.S).

### Функция `_bit_order_name(value: Optional[int]) -> Optional[str]`

### Функция `_proved_catalog_call(api: str, regs: Mapping[int, int]) -> Optional[dict[str, Any]]`

Доказанные константы аргументов вызова (AVR ABI: r24, r22, r20, r18 — по одному байту на аргумент) или None, если доказать нечего.

### Функция `_append_dedup_call(bundle: 'EvidenceBundle', fields: dict[str, Any]) -> None`

### Функция `_apply_catalog_matches(bundle: 'EvidenceBundle', program: IRProgram, matches: list[dict[str, Any]], add_library: Any) -> None`

Совпадения каталога -> evidence: точная обёртка + доказанные аргументы вызова генерируются; совпадение только движка (countPulseASM) или близость без точности — fingerprint/hint-присутствие и честный unsupported.

### Класс `EvidenceBundle`

#### Метод `to_dict(self) -> dict[str, Any]`

#### Метод `from_dict(cls, data: Mapping[str, Any]) -> 'EvidenceBundle'`

#### Метод `generating_api_calls(self) -> list[dict[str, Any]]`

Только доказанные вызовы: hint/conflict генератор использовать не должен.

#### Метод `render_text(self) -> str`

### Функция `_signature_items(signature_matches: Iterable[Any] | None) -> list[dict[str, Any]]`

### Функция `_arduino_pin_number(label: str, mcu: str='', port: str='', bit: int=-1) -> Optional[int]`

'D13 / PB5' -> 13; 'A0' -> None — на Mega 2560/1280 PF0..7 = A0..A7 = цифровые 54..61 и PK0..7 = A8..A15 = 62..69: метка «A0» для PF0 прятала настоящий цифровой пин (pinMode шага AccelStepper приходил с pin=null).

### Функция `build_evidence(program: Optional[IRProgram], raw_asm: str='', *, mcu_type: str='', f_cpu: int=16000000, board_id: str='', firmware_sha256: str='', pin_report: Optional[PinReport]=None, signature_matches: Iterable[Any] | None=None, strings: Iterable[str] | None=None, trusted_function_names: Mapping[int, str] | None=None, probe_catalog: Any=None) -> EvidenceBundle`

Собирает доказательства из IR/pin/сигнатур/доверенных имён.

## `core.analysis.arduino_semantic`

> Модуль:
> Регистровая транслитерация IR для эвристического трека плана v2.
>
> Пофункционная транслитерация инструкций в C++-операторы (fallback для
> функций, которые строгий лифтер не поднял доказуемо) плюс разбор вывода
> лифтера на пролог и тела функций. Используется heuristic_cpp и pseudo-C;
> каждая догадка помечается UNVERIFIED sem_*.

Константы модуля: `_MIN_DELAY_US = 50`, `_FLAG_VARS = ('_C', '_Z', '_N', '_V', '_S', '_H', '_T', '_I')`, `_FLAG_BY_BIT = {0: '_C', 1: '_Z', 2: '_N', 3: '_V', 4: '_S', 5: '_H', 6: '_T', 7: '_I'}`, `_BRANCH_COND = {'brcc': '!_C', 'brcs': '_C', 'breq': '_Z', 'brge': '!(_N ^ _V)', 'brhc': '_H…`, `_TEMP_VARS_CLEAN = ('_t', '_c', '_w')`, `_ABI_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)`

### Функция `_target_int(record: Mapping[str, Any]) -> Optional[int]`

### Функция `_sequence(program: Any, entry: int) -> list[tuple[int, str, list[str], Mapping[str, Any]]]`

Инструкции функции по возрастанию адреса: (addr, mnemonic, operands, record).

### Функция `_delay_text(us: int) -> str`

### Функция `_find_delay_loops(seq, f_cpu: int) -> dict[int, tuple[int, int]]`

Подсчитанные циклы: {индекс начала: (индекс после цикла, микросекунды)}.

### Функция `_brace_delta(line: str) -> int`

### Функция `_split_liftoff(code: str) -> tuple[list[str], dict[int, tuple[str, list[str]]]]`

(пролог без шапки/include, {entry: (kind, строки блока)}) из текста лифтера.

### Функция `_translit_rw(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]`

(читаемые, записываемые) регистры инструкции для live-in анализа.

### Функция `_translit_params(seq) -> list[int]`

ABI-регистры (r24/r25/…), читаемые до первой записи — параметры функции.

### Функция `_sfr_ref(record: Mapping[str, Any], io_addr: Optional[int], defines: set[str]) -> str`

### Функция `_translit_stmts(ctx: dict, index: int, addr: int, mnemonic: str, ops: list[str], record: Mapping[str, Any]) -> list[str]`

C++-операторы одной инструкции (без отступа). ctx — словарь ниже.

### Функция `_transliterate_function(program: Any, entry: int, new_name: str, ctx: dict, *, void_sig: bool=False, reason: str='') -> Optional[list[str]]`

Тело fallback_ir-функции регистровой транслитерацией; None при пустой функции.

### Функция `_subst_word_clean(line: str, var: str, expr: str) -> str`

### Функция `_mentions(expr: str, var: str) -> bool`

### Функция `cleanup_translit_lines(lines: list[str], *, drop_temp_decls: bool=True, drop_sem_stack: bool=True) -> list[str]`

Снять регистрово-флаговую бухгалтерию транслитерации без изменения семантики.

### Функция `_drop_unreferenced_labels_dc(lines: list[str]) -> list[str]`

### Функция `_fold_backward_goto_loops_dc(lines: list[str]) -> list[str]`

``L: ... if (c) goto L;`` -> ``do { ... } while (c);`` (простые случаи).

### Функция `_fold_byte_idioms_dc(lines: list[str]) -> list[str]`

### Функция `_fold_load_modify_store_dc(lines: list[str]) -> list[str]`

``r = (uint8_t)G; r += 1; G = merge(G, r)`` -> ``G += 1;`` (младший байт).

### Функция `_drop_zero_register_dc(lines: list[str]) -> list[str]`

### Функция `_inline_single_use_dc(lines: list[str]) -> list[str]`

Инлайн SSA-темпов лифтера, используемых ровно один раз после записи.

### Функция `_drop_dead_temp_assigns_dc(lines: list[str]) -> list[str]`

Присваивания темпам/регистрам, значение которых больше нигде не читается.

### Функция `_drop_overwritten_assigns_dc(lines: list[str]) -> list[str]`

Побочно-свободные присваивания, перезаписанные до любого чтения.

### Функция `rename_decompiled_vars(sig: str, lines: list[str]) -> tuple[str, list[str]]`

Переименовать параметры in_rN и SSA-темпы в читаемые имена (t0, i, j).

### Функция `_collapse_empty_loops_dc(lines: list[str]) -> list[str]`

### Функция `_drop_dead_decls_dc(lines: list[str], sig: str) -> list[str]`

### Функция `_fold_zero_reg_seed_dc(lines: list[str], sig: str) -> list[str]`

Seed-объявление ``uint8_t in_r1 = 0;`` (нулевой регистр) -> литерал 0.

### Функция `_drop_dead_multi_decls_dc(lines: list[str], sig: str) -> list[str]`

Мульти-объявления вида ``uint8_t _C = 0, _Z = 0, ...;``: выкинуть деклараторы, которые больше нигде не читаются.

### Функция `cleanup_decompiled_lines(lines: list[str], *, sig: str='', inline_temps: bool=True, rename: bool=True) -> tuple[str, list[str]]`

Проход читаемости поверх тел heuristic/pseudo (см. шапку раздела).

## `core.analysis.asm_reachability`

> Модуль:
> Conservative instruction-level reachability for textual AVR assembly.
>
> This is an analysis aid, not a complete proof of runtime reachability. It uses
> intra-function constant data-flow for adjacent ADIW/SBIW/CP/CPI-to-branch
> patterns; other conditions remain conservative. Direct calls include the callee and, when
> its body may return, the return-site. Interrupt-enable state is not inferred.

### Функция `parse_flash_byte_map(raw_asm: str) -> Dict[int, int]`

Extract address-annotated bytes, including instructions and inline data.

### Функция `_infer_x_postincrement_loop_range(store: ParsedInsn, insns: list[ParsedInsn], label_to_addr: Dict[str, int]) -> tuple[int, int] | None`

Recognize the narrow AVR idiom `st X+` followed by CPI/CPC/BREQ loop exit.

### Функция `_avr_flag_effects(insn: ParsedInsn) -> Dict[str, List[str]]`

Return SREG flag dependencies/effects for common AVR operations, not flag values.

### Функция `_fallthrough_analysis_groups(func_insns, next_address: Dict[int, int])`

Join adjacent parser function slices when execution can fall through their label boundary.

### Функция `_known_branch_taken(insn: ParsedInsn, insns, dataflow) -> bool | None`

Resolve common AVR branches after an adjacent, constant flag setter.

### Класс `TranslationGateResult`

Fail-closed coverage result for a proposed instruction-form backend.

#### Метод `to_dict(self) -> Dict[str, Any]`

### Класс `AsmReachabilityReport`

Conservative reachable instruction addresses and unresolved transfers.

#### Метод `to_intermediate_dict(self) -> Dict[str, Any]`

Serialize a deterministic CFG-oriented IR; this is not generated C++ or proof of equivalence.

#### Метод `to_intermediate_json(self) -> str`

### Функция `instruction_form_signature(mnemonic: str, operands: Iterable[str]) -> str`

Normalize an AVR instruction to an emitter-facing form signature.

### Функция `evaluate_translation_gate(report: AsmReachabilityReport, supported_forms: Set[str]) -> TranslationGateResult`

Fail closed unless every reachable operand form and address transfer is accounted for.

### Функция `_derive_basic_blocks(records: List[Dict[str, Any]], edges: List[Tuple[int, int, str]], entries: Set[int], function_entries: Set[int]) -> List[Dict[str, Any]]`

Partition reachable instruction records at every CFG leader/terminator.

### Функция `_find_natural_loops(blocks: List[Dict[str, Any]], edges: List[Tuple[int, int, str]], entries: Set[int], function_entries: Set[int]) -> List[Dict[str, Any]]`

Find dominator-backed natural loops in the interprocedural CFG with call edges excluded.

### Функция `parsed_listing(raw_asm: str, mcu_type: str, f_cpu: int) -> Tuple[AnalysisContext, Dict[int, int]]`

Разбор листинга и байты flash. Результат общий: его только читают.

### Класс `_ListingIndex(NamedTuple)`

Всё, что не зависит от точек входа. Общее для обходов: только для чтения.

### Функция `_listing_index(raw_asm: str, mcu_type: str, f_cpu: int) -> _ListingIndex`

### Функция `analyze_asm_reachability(raw_asm: str, entry_addresses: Iterable[int | str], *, mcu_type: str='atmega328p', f_cpu: int=16000000, max_instructions: int=100000, prune_constant_branches: bool=True, table_targets: Optional[Mapping[int, Sequence[int]]]=None, table_jumps: Iterable[int]=()) -> AsmReachabilityReport`

Walk a conservative instruction CFG from one or more byte-address roots.

## `core.analysis.avr_code_pointers`

> Модуль:
> Числа прошивки, которые могут быть адресами flash.
>
> Функция, вызываемая только по указателю (виртуальные методы, ``attachInterrupt``,
> таблицы функций), не видна обходу прямых вызовов. Её словный адрес лежит в flash
> (PROGMEM или образ ``.data``) или загружается парой ``ldi``. Отличить такое число
> от обычной константы по байтам нельзя, поэтому всё найденное — кандидаты: лишняя
> цель ``icall`` только добавляет ветвь диспетчера, а лишнее закрепление адреса в
> точном варианте только ограничивает правку.

Константы модуля: `_PAIR_GAP = 3`, `_MAX_BOOT_SECTION = 8192`, `_BOOT_GAP = 256`, `_BOOT_GAP_MIN = 32`

### Функция `application_end(flash: Mapping[int, int], code_addresses: Iterable[int], flash_size: int, insns: Optional[Mapping[int, Instruction]]=None) -> Tuple[int, Optional[int]]`

Конец программы и начало отдельного загрузчика в верхней части flash.

### Функция `data_load_start(insns: Mapping[int, Instruction], table_end: int, flash_size: int) -> Tuple[Optional[int], Dict[int, str]]`

Начало образа ``.data`` и {``ldi`` в ``__do_copy_data``: "lo8", "hi8" или "hh8"}.

### Функция `code_region(insns: Mapping[int, Instruction], reset: int, end: int) -> Dict[int, Instruction]`

Инструкции кода: от ``reset`` до ``end`` и трамплины ``jmp`` перед ним (ниже — PROGMEM).

### Функция `call_targets(insns: Mapping[int, Instruction]) -> Set[int]`

### Функция `function_starts(insns: Mapping[int, Instruction], reachable: Container[int], low: int) -> Set[int]`

Инструкции не ниже ``low``, с которых может начинаться функция.

### Класс `Constant(NamedTuple)`

16-битное значение, собранное из двух инструкций с непосредственным операндом.

### Функция `_pointer_use(insns: Mapping[int, Instruction], address: int) -> str`

Как читается Z после его загрузки по адресу ``address``.

### Функция `immediate_constants(insns: Mapping[int, Instruction]) -> List[Constant]`

Пары ``ldi``/``ldi`` и ``subi``/``sbci`` (прибавление адреса) в соседние регистры.

### Функция `prologue_returns(insns: Mapping[int, Instruction], constants: List[Constant]) -> Dict[int, Constant]`

``-mcall-prologues``: ``ldi r30/r31`` с адресом возврата перед ``jmp __prologue_saves__``.

### Функция `data_words(flash: Mapping[int, int], code_bytes: Container[int], low: int) -> Dict[int, int]`

{адрес: значение} всех 16-битных слов вне кода, в любом смещении.

### Функция `_string_starts_at(flash: Mapping[int, int], address: int) -> bool`

Непустая строка с завершающим нулём, перед которой тоже нуль (конец предыдущей).

### Класс `Referenced(NamedTuple)`

### Функция `referenced_addresses(insns: Mapping[int, Instruction], flash: Mapping[int, int], reachable: Mapping[int, int], table_end: int, reset: int, symbolic: Container[int]=(), computed_jumps: bool=False, map_base: int=0, symbolic_words: Container[int]=()) -> Referenced`

Что в прошивке может быть адресом.

## `core.analysis.avr_executor`

> Модуль:
> Fail-closed reference stepper for a declared subset of classic AVR instructions.
>
> This is an executable semantics aid, not a cycle-accurate AVR simulator,
> peripheral model, or ASM-to-C++ translator. Unsupported instructions raise.

Константы модуля: `_FLAG_BIT = {'C': 0, 'H': 5, 'I': 7, 'N': 2, 'S': 4, 'T': 6, 'V': 3, 'Z': 1}`

### Функция `_reg(token: str) -> int | None`

### Функция `_number(token: str) -> int | None`

### Функция `_addr(token: str) -> int`

### Класс `AVRExecutionState`

Byte-oriented core state for instruction-level differential tests.

#### Метод `__post_init__(self) -> None`

#### Метод `_sync_sp(self) -> None`

#### Метод `_sync_sreg(self) -> None`

#### Метод `_read_data(self, address: int) -> int`

#### Метод `_write_data(self, address: int, value: int) -> None`

#### Метод `_flags(self) -> dict[str, int]`

#### Метод `_merge_flags(self, flags: Mapping[str, int]) -> None`

#### Метод `_successor(instruction: Mapping[str, Any], kind: str) -> int | None`

#### Метод `step(self, instruction: Mapping[str, Any]) -> int`

Execute one IR record and optionally capture a full architectural/data-space trace.

#### Метод `run_until(self, instructions: Mapping[int, Mapping[str, Any]], *, stop_pcs: Sequence[int], max_steps: int=10000) -> dict[str, Any]`

Run a bounded instruction path; report stopping reason without guessing.

#### Метод `trace_json(self) -> str`

Serialize observed stepper state for comparison; this trace is not cycle-accurate.

#### Метод `_execute_instruction(self, instruction: Mapping[str, Any]) -> int`

Execute one IR instruction record; return the updated byte-address PC.

#### Метод `_pointer_value(self, operand: str) -> int`

#### Метод `_set_pointer_value(self, operand: str, value: int) -> None`

## `core.analysis.avr_hardware_defs`

> Модуль:
> Справочники аппаратных регистров (SFR/MMIO), битов, границ SRAM и распиновки
> Arduino для всех 9 AVR-профилей из `core/mcu_profiles.py`.
>
> Поддерживает автоматическое дополнение таблиц парсингом `avr/io*.h` из
> установленного `avr-gcc` (при наличии на машине пользователя).

Константы модуля: `AVR_SRAM_BOUNDS = {'atmega1280': (512, 8192), 'atmega168p': (256, 1024), 'atmega2560': (512, 81…`, `_MCU_IO_HEADER = {'atmega1280': 'iom1280.h', 'atmega168p': 'iom168p.h', 'atmega2560': 'iom2560…`, `COMMON_BIT_NAMES = {'ADCSRA': {0: 'ADPS0', 1: 'ADPS1', 2: 'ADPS2', 3: 'ADIE', 4: 'ADIF', 5: 'ADA…`, `_TMR_PRESCALE_STD = {0: 'stopped', 1: '/1', 2: '/8', 3: '/64', 4: '/256', 5: '/1024', 6: 'ext↓', …`, `_TMR_PRESCALE_T2 = {0: 'stopped', 1: '/1', 2: '/8', 3: '/32', 4: '/64', 5: '/128', 6: '/256', 7:…`, `_ADC_PRESCALE = {0: 2, 1: 2, 2: 4, 3: 8, 4: 16, 5: 32, 6: 64, 7: 128}`, `_WDT_PERIOD_MS = {0: 16, 1: 32, 2: 64, 3: 125, 4: 250, 5: 500, 6: 1000, 7: 2000, 8: 4000, 9: 8…`, `_PINMAP_LEONARDO = {('B', 4): 'D8', ('B', 5): 'D9', ('B', 6): 'D10', ('B', 7): 'D11', ('C', 6): …`, `_PINMAP_TINY85 = {('B', 0): 'PB0 / MOSI / SDA', ('B', 1): 'PB1 / MISO / LED', ('B', 2): 'PB2 /…`, `_PINMAP_NANO_EVERY = {('A', 0): 'D2', ('A', 1): 'D7', ('B', 0): 'D9', ('B', 1): 'D10', ('B', 2): '…`

### Класс `RegisterInfo`

### Функция `_port_triplet(io_or_mem: Dict[int, RegisterInfo], base: int, letter: str) -> None`

### Функция `_build_m328_io() -> Dict[int, RegisterInfo]`

### Функция `_add_usart(mem: Dict[int, RegisterInfo], base: int, idx: int) -> None`

### Функция `_add_timer16(mem: Dict[int, RegisterInfo], base: int, idx: int, *, has_c: bool=False) -> None`

### Функция `_build_m328_mem() -> Dict[int, RegisterInfo]`

### Функция `_build_m2560_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]`

### Функция `_build_m32u4_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]`

### Функция `_build_m8_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]`

### Функция `_build_tn85_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]`

### Функция `_build_m4809_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]`

### Функция `_select_pinmap(mcu_type: str, board_id: Optional[str]=None) -> Dict[Tuple[str, int], str]`

### Функция `parse_avr_io_header(header_path: Path) -> Tuple[Dict[int, str], Dict[int, str]]`

Извлекает `_SFR_IO8`/`_SFR_MEM8` из заголовочного файла `avr/io*.h`.

### Функция `_find_io_header(mcu_type: str, toolchain_bin_dir: Optional[Path]) -> Optional[Path]`

### Класс `HardwareDefs`

#### Метод `lookup_io(self, addr: int) -> Optional[RegisterInfo]`

#### Метод `lookup_mem(self, addr: int) -> Optional[RegisterInfo]`

#### Метод `is_sram(self, addr: int) -> bool`

#### Метод `pin_label(self, port_letter: str, bit: int) -> str`

#### Метод `bit_label(self, reg_info: RegisterInfo, bit: int) -> str`

#### Метод `format_bitmask(self, reg_info: RegisterInfo, value: int, *, f_cpu: int=0) -> str`

Расшифровывает 8-битную константу, записываемую в SFR (биты, предделитель, UART-кадр).

#### Метод `to_register_maps(self) -> Tuple[Dict[int, str], Dict[int, str]]`

Возвращает (io_addr -> name, mem_addr -> name) для визуальной подмены в overlay.

### Функция `_infer_peripheral(name: str) -> str`

### Функция `get_hardware_defs(mcu_type: str, board_id: Optional[str]=None, toolchain_bin_dir: Optional[str]=None) -> HardwareDefs`

Возвращает словарь SFR/пинов для AVR (для неизвестного МК — пустой безопасный объект).

## `core.analysis.avr_jump_tables`

> Модуль:
> Таблицы переходов avr-gcc: ``switch`` и конструкторы через ``__tablejump2__``.
>
> Код берёт номер ветви, проверяет границу, прибавляет начало таблицы и переходит
> в ``__tablejump2__`` из libgcc (или в такую же развёрнутую последовательность):
> она удваивает номер, читает из flash словный адрес и переходит по нему
> (``ijmp``, на МК с EIND — ``eijmp``). Начало и длина таблицы видны по константам
> этого кода, поэтому цели находятся без выполнения прошивки. Используется списком
> пинов (``pin_explorer``) и переводом в C++ (``ir_program``).

Константы модуля: `_TWO_WORDS = {'call', 'jmp', 'lds', 'sts'}`, `_MAX_CASES = 512`

### Класс `Instruction(NamedTuple)`

### Функция `parse_instructions(raw_asm: str, mcu_type: str, f_cpu: int) -> Dict[int, Instruction]`

Все инструкции листинга по байтовым адресам, в том числе недостижимые.

### Функция `previous_address(insns: Mapping[int, Instruction], address: int) -> Optional[int]`

### Функция `_preceding(insns: Mapping[int, Instruction], address: int, count: int) -> List[Instruction]`

До ``count`` инструкций перед ``address``, ближайшая первой.

### Функция `is_trampoline(insns: Mapping[int, Instruction], start: int, jump: int) -> bool`

От ``start`` до перехода ``jump`` только вычисление адреса: это ещё не сама цель.

### Функция `table_jump(insns: Mapping[int, Instruction], start: int) -> Optional[int]`

Адрес ``ijmp``/``eijmp``, если по ``start`` — ``__tablejump2__``: номер в Z удваивается, по нему из flash читается адрес.

### Функция `table_jump_before(insns: Mapping[int, Instruction], jump: int) -> Optional[int]`

Начало развёрнутой в функции таблицы переходов, которая кончается переходом ``jump``.

### Функция `_entries(insns: Mapping[int, Instruction], flash: Mapping[int, int], first_word: int, count: int, words: Optional[Dict[int, int]]=None) -> List[int]`

Цели ``count`` записей таблицы (словные адреса); пусто, если хоть одна ведёт не в код.

### Функция `switch_targets(insns: Mapping[int, Instruction], flash: Mapping[int, int], site: int, words: Optional[Dict[int, int]]=None) -> List[int]`

Цели ``switch``, переходящего в таблицу по адресу ``site``.

### Функция `constructor_targets(insns: Mapping[int, Instruction], flash: Mapping[int, int], site: int, words: Optional[Dict[int, int]]=None) -> List[int]`

Конструкторы глобальных объектов: ``call __tablejump2__`` по адресу ``site`` в цикле ``__do_global_ctors``, где Z идёт по словным адресам от ``__ctors_end`` вниз до ``__ctors_start``. Пусто, если код не похож на этот цикл.

### Класс `JumpTables`

Все таблицы переходов программы.

#### Метод `edges(self) -> Dict[int, List[int]]`

Дополнительные цели инструкций для анализа достижимости.

#### Метод `covered_jumps(self) -> Set[int]`

``ijmp``/``eijmp``, у которых известны цели всех ведущих в них переходов.

### Функция `find_jump_tables(insns: Mapping[int, Instruction], flash: Mapping[int, int]) -> JumpTables`

## `core.analysis.avr_semantics`

> Модуль:
> Small, explicit AVR ALU reference semantics for differential tests.
>
> This module models selected arithmetic/logical instructions only. It is not an
> AVR emulator, timing model, peripheral model, or firmware translator.

Константы модуля: `_BRANCH_FLAG = {'brcc': ('C', False), 'brcs': ('C', True), 'breq': ('Z', True), 'brge': ('S'…`, `_SREG_BIT = {'clc': 0, 'clh': 5, 'cli': 7, 'cln': 2, 'cls': 4, 'clt': 6, 'clv': 3, 'clz':…`

### Класс `ALUResult`

### Функция `evaluate_branch_condition(mnemonic: str, sreg: Dict[str, int]) -> bool`

Evaluate common AVR BRxx conditions from an SREG snapshot.

### Функция `should_skip_next(mnemonic: str, *, rd: int | None=None, rr: int | None=None, bit_index: int | None=None, io_value: int | None=None) -> bool`

Evaluate CPSE/SBIC/SBIS/SBRC/SBRS; true means skip one whole instruction.

### Класс `AVRDataSpace`

Byte-addressed AVR data space; register/IO/SRAM share one address array.

#### Метод `__post_init__(self) -> None`

#### Метод `read(self, address: int) -> int`

#### Метод `write(self, address: int, value: int) -> None`

#### Метод `io_data_address(io_address: int) -> int`

#### Метод `in_io(self, io_address: int) -> int`

#### Метод `out_io(self, io_address: int, value: int) -> None`

#### Метод `set_clear_io_bit(self, mnemonic: str, io_address: int, bit_index: int) -> int`

### Класс `PointerAddress`

### Функция `resolve_avr_pointer(base: int, operand: str) -> PointerAddress`

Resolve AVR X/Y/Z direct, pre-decrement, post-increment, or Y/Z+q access.

### Класс `MemoryAccessResult`

### Функция `execute_data_memory(mnemonic: str, data_space: AVRDataSpace, base: int, pointer_operand: str, *, value: int | None=None) -> MemoryAccessResult`

Execute one LD/ST/LDD/STD byte transfer over unified AVR data space.

### Функция `execute_register_transfer(mnemonic: str, registers: Sequence[int], *, rd: int | None=None, operand: int | None=None) -> list[int]`

Execute NOP/LDI/MOV/MOVW/SWAP/SER register effects, without SREG changes.

### Функция `execute_lpm(flash: Sequence[int] | Mapping[int, int], z: int, *, postincrement: bool=False) -> Tuple[int, int]`

Execute LPM Rd,Z or LPM Rd,Z+ using byte-addressed program memory.

### Функция `skip_target_pc(pc: int, skipped_instruction_size: int) -> int`

Return the byte-address PC after a one-word skip and its following instruction.

### Функция `push_stack_byte(data_memory: MutableMapping[int, int], sp: int, value: int) -> int`

AVR byte PUSH: store at current SP, then decrement SP.

### Функция `push_return_address(data_memory: MutableMapping[int, int], sp: int, return_pc_byte_address: int, *, pc_word_bits: int=14) -> int`

Push an AVR 16-bit word-addressed return PC (LSB first at the higher SRAM address).

### Функция `pop_return_address(data_memory: MutableMapping[int, int], sp: int, *, pc_word_bits: int=14) -> Tuple[int, int]`

Pop an AVR return word address and convert it back to a byte-addressed PC.

### Функция `pop_stack_byte(data_memory: MutableMapping[int, int], sp: int) -> Tuple[int, int]`

AVR byte POP: increment SP, then load from the incremented address.

### Функция `execute_sreg_bit_instruction(mnemonic: str, sreg: int, *, value: int=0, bit_index: int | None=None) -> tuple[int, int]`

Execute AVR SREG bit controls and BST/BLD; return (new SREG, new byte).

### Функция `execute_alu(mnemonic: str, rd: int, rr: int=0, *, carry_in: int=0, old_z: int=1, width: int=8) -> ALUResult`

Execute a supported AVR ALU operation, returning only flags it modifies.

## `core.analysis.binary_inspector`

> Модуль:
> Инспектор бинарного образа прошивки: чтение сырых байт, извлечение строк (ASCII / UTF-16)
> и расчёт энтропии Шеннона по блокам и сегментам.
>
> Используется как виджетами GUI (Strings, Hex & Энтропия), так и внутренним
> AI-агентом (инструменты `list_strings` и `read_bytes`).

### Класс `ExtractedString`

### Класс `EntropyBlock`

### Функция `_fmt_addr(addr: int, address_bits: int=32) -> str`

### Функция `shannon_entropy(data: bytes) -> float`

Вычисляет энтропию Шеннона (0.0 .. 8.0 бит/байт).

### Функция `_classify_block(data: bytes, entropy: float) -> Tuple[float, EntropyClass]`

### Функция `_is_printable_ascii(b: int) -> bool`

### Класс `BinaryInspector`

Read-only кэшированный доступ к сегментам, строкам и энтропии прошивки.

#### Метод `__init__(self, segments: List[Tuple[str, int, bytes]], *, address_bits: int=32, endianness: str='little', source_name: str='', flash_size: int=0)`

#### Метод `from_file(cls, firmware_path: Union[str, Path], mcu_type: str='atmega328p') -> 'BinaryInspector'`

#### Метод `total_bytes(self) -> int`

#### Метод `find_segment(self, address: int) -> Optional[Tuple[str, int, bytes]]`

#### Метод `read_bytes(self, address: int, length: int=64, *, max_length: int=4096) -> Dict[str, Any]`

Читает до `max_length` байт, начиная с `address`, внутри одного сегмента.

#### Метод `decode_integers(data: bytes, fmt: Literal['u16le', 'u16be', 'u32le', 'u32be']) -> List[int]`

#### Метод `format_hex_dump(self, start_address: int, length: int=1024, bytes_per_line: int=16) -> str`

Форматирует классический hex+ASCII дамп для отображения в GUI.

#### Метод `extract_strings(self, *, min_len: int=4, include_utf16le: bool=True, include_utf16be: Optional[bool]=None, max_strings: int=5000) -> List[ExtractedString]`

Извлекает печатные ASCII и UTF-16 строки с адресами (результат кэшируется).

#### Метод `compute_entropy(self, *, block_size: int=256, max_blocks: int=1024) -> Dict[str, Any]`

Рассчитывает энтропию по блокам (авто-масштабируя `block_size` для больших образов).

## `core.analysis.c_skeleton`

> Модуль:
> Готовый читаемый C-скелет всей программы.
>
> C-скелет — третий скелет в тройке asm_skeleton / ir_skeleton / c_skeleton:
> вся прошивка одним C-файлом на уровне функций (прототипы, глобалки,
> PROGMEM-таблицы, тела), без Arduino-обёртки setup()/loop() — это работа
> готового скетча (sketch_ready). Тела берутся из эвристического трека
> (доказанные строгим сервером — как есть, остальные — транслитерация с
> пометками GUESS/UNVERIFIED) и проходят презентационный readable-слой
> (`readable_cpp`): SSA-имена свёрнуты в обычные переменные, флаги —
> словами (`carry`), goto-диспетчеризация, которую не удалось доказать,
> остаётся явными метками, а не выдумывается.
>
> Статус честный: C-скелет — читаемая реконструкция с догадками там, где
> доказательства нет; собираемость проверяется хост-g++ вызывающим кодом
> (трек heuristic — UNVERIFIED по построению).

Константы модуля: `C_SKELETON_MARKER = '// C-SKELETON: вся программа прошивки читаемым C-файлом (уровень функций)'`

### Функция `_strip_leading_comments(text: str) -> str`

### Функция `build_c_skeleton(program: Any=None, heuristic: Any=None, *, f_cpu: int=16000000) -> str`

Собрать готовый читаемый C-скелет программы.

## `core.analysis.call_graph`

> Модуль:
> Построение и послойная раскладка графа вызовов (Call Graph) и графа потока
> управления (CFG) без Qt и без внешних библиотек (Stage 6D).
>
> Поддерживает:
> - `build_call_graph(db, raw_asm)` — узлы из `AnalysisDB.functions` (или ASM),
>   рёбра из `callers`/`callees` и `db.xrefs` (`kind == "call"`).
> - `filter_call_graph_neighborhood(graph, center_id, depth=2)` — сфокусированная
>   окрестность функции (BFS вверх и вниз).
> - `build_cfg_from_asm(raw_asm, func_name_or_addr, db=None)` — CFG базовых блоков
>   AVR с переиспользованием `core.analysis.dataflow._build_cfg`.
> - `build_cfg_from_rizin(agfj_entry)` — CFG из JSON `agfj` (Rizin, для ARM/RISC-V/TriCore/PPC).
> - `layout_layered_graph(graph)` — детерминированная послойная раскладка с
>   обработкой циклов (`is_back_edge`) и барицентрической минимизацией пересечений.
> - `GraphData.to_dot()` — экспорт в формат Graphviz DOT.

Константы модуля: `_MAX_BLOCK_LINES = 12`

### Класс `GraphNode`

### Класс `GraphEdge`

### Класс `GraphData`

#### Метод `to_dot(self) -> str`

Экспортирует граф в текстовый формат Graphviz DOT.

### Функция `_dot_esc(s: str) -> str`

### Функция `_classify_func_role(name: str, tags: Sequence[str], _is_entry: bool) -> str`

### Функция `_parse_asm_light(raw_asm: str, db: Optional[AnalysisDB]=None) -> AnalysisContext`

### Функция `build_call_graph(db: AnalysisDB, raw_asm: str='', *, max_nodes: int=250, hide_isolated: bool=False) -> GraphData`

Строит ориентированный граф вызовов функций из `AnalysisDB` (и опционально ASM).

### Функция `filter_call_graph_neighborhood(graph: GraphData, center_id: str, *, depth: int=2, include_callers: bool=True, include_callees: bool=True) -> GraphData`

Возвращает подграф в радиусе `depth` переходов от узла `center_id`.

### Функция `build_cfg_from_asm(raw_asm: str, func_name_or_addr: str, *, db: Optional[AnalysisDB]=None) -> GraphData`

Строит CFG базовых блоков AVR для одной функции из ASM-листинга.

### Функция `_clean_rizin_node_body(body: str) -> List[str]`

### Функция `build_cfg_from_rizin(agfj_entry: Dict[str, Any]) -> GraphData`

Конвертирует объект функции из Rizin CFG JSON в `GraphData`. Поддерживает оба формата: - legacy / Radare2 `agfj`: `{"name": ..., "blocks": [{"offset", "jump", "fail", "ops"}]}`; - Rizin 0.9+ `agf json`: `{"nodes": [{"id", "title", "body", "offset", "out_nodes"}]}`.

### Функция `layout_layered_graph(graph: GraphData, *, node_w: float=195.0, node_h_base: float=52.0, line_h: float=15.0, h_gap: float=60.0, v_gap: float=88.0) -> GraphData`

Выполняет детерминированную послойную раскладку (Sugiyama-подобную, с циклами).

## `core.analysis.chunker`

> Модуль:
> Чанкинг больших ассемблерных листингов и функций для ограниченного контекста LLM.

### Класс `CodeChunk`

Один фрагмент кода с привязкой к строкам и (при наличии) функции.

### Функция `chunk_text(text: str, max_chars: int=8000, overlap_lines: int=4, function_name: str='', start_address: str='') -> List[CodeChunk]`

Разбивает произвольный текст на фрагменты строго по границам строк, не превышая `max_chars` (если одиночная строка длиннее `max_chars`, она безопасно усекается с пометкой `... [truncated]`).

### Функция `chunk_asm_by_functions(full_asm: str, functions: Iterable[dict[str, Any]], max_chars: int=8000, overlap_lines: int=4) -> List[CodeChunk]`

Группирует ассемблерный листинг по границам функций. - Мелкие функции объединяются в один чанк (до `max_chars`), экономя запросы. - Крупные функции (> `max_chars`) режутся на под-чанки с перекрытием строк. - Если функции не переданы или их метки не найдены, выполняется `chunk_text()`.

## `core.analysis.code_tools`

> Модуль:
> Вспомогательные функции (без Qt) для навигации, поиска определений и структуры
> ASM и C/C++ кода в редакторах MCU Reconstruction IDE.

### Функция `extract_asm_line_address(line: str) -> Optional[str]`

Извлекает нормализованный адрес (например, '0x0042') из комментария строки ASM.

### Функция `extract_asm_label(line: str) -> Optional[str]`

Возвращает имя метки в начале строки ASM (если это строка-метка).

### Функция `find_asm_symbol_line(asm_text: str, token: str, *, address_hint: Optional[str]=None) -> Optional[int]`

Возвращает 1-based номер строки определения метки или адреса `token` в ASM. Поддерживает как `sub_0042`, так и `0x0042`, а также переименованные метки в overlay-режиме (`uart0_putc: ; orig: sub_0042`).

### Функция `extract_cpp_outline(cpp_code: str) -> List[Dict[str, object]]`

Извлекает список `ISR`, `struct`/`class`/`enum` и функций из C/C++ файла для выпадающего меню быстрой навигации (Outline).

### Функция `find_cpp_definition(cpp_code: str, symbol: str) -> Optional[int]`

Ищет 1-based номер строки определения функции, типа, макроса или переменной в C/C++.

## `core.analysis.dataflow`

> Модуль:
> Внутрипроцедурный Data-Flow анализ (распространение констант и liveness)
> и вывод сигнатур AVR-GCC ABI (Stage 6B, без Qt).
>
> Используется проходами `DataFlowAndAbiPass` и `StructuresAndTablesPass`
> для точного декодирования битовых масок SFR, вычисления `UBRR`/задержек,
> определения прототипов `FunctionSignature`, таблиц `switch/case`, структур
> и `PROGMEM`-массивов.

Константы модуля: `UNDEF = -1`, `TOP = -2`, `_COND_BRANCH_PREFIX = 'br'`, `_PTR_TO_LO = {'x': 26, 'y': 28, 'z': 30}`, `_ABI_SLOTS = ((24, 25), (22, 23), (20, 21), (18, 19), (16, 17))`, `_MAX_WORKLIST_INSNS = 4000`

### Функция `parse_reg(token: str) -> Optional[int]`

### Функция `parse_imm(token: str) -> Optional[int]`

### Функция `parse_disp_operand(token: str) -> Optional[Tuple[int, int]]`

Разбирает `Y+k` / `Z+k` -> `(lo_reg, offset)`.

### Функция `parse_ptr_operand(token: str) -> Optional[Tuple[int, str]]`

Разбирает `X`, `Y+`, `-Z` -> `(lo_reg, mode)` где mode in ('', '+', '-').

### Функция `is_cond_branch(mnem: str) -> bool`

### Функция `resolve_branch_target(ins: Any, label_to_addr: Dict[str, int]) -> Optional[int]`

Возвращает байтовый адрес цели перехода/вызова или None.

### Функция `meet_val(a: int, b: int) -> int`

### Функция `get_pair_const(regs: Sequence[int], lo: int) -> Optional[int]`

### Класс `BasicBlock`

### Класс `FunctionSignature`

#### Метод `format_c(self, func_name: str, *, static: bool=False) -> str`

### Класс `FunctionDataFlow`

### Функция `avr_insn_rw(ins: Any) -> Tuple[Set[int], Set[int], Set[int]]`

Возвращает `(reads, writes, consumed_as_sink)` для AVR-инструкции. `consumed_as_sink` — регистры, переданные во внешний сток (`out`/`sts`/`st`/`std`), чтобы отличать scratch-регистры перед записью в SFR от возвращаемого значения.

### Функция `_build_cfg(insns: Sequence[Any], label_to_addr: Dict[str, int]) -> List[BasicBlock]`

### Функция `_transfer_insn(ins: Any, regs: List[int], carry: int, pair_base: Dict[int, int], pending_subi: Dict[int, int], flash_bytes: Optional[Dict[int, int]]=None) -> Tuple[int, Dict[int, int], Dict[int, int]]`

Выполняет один шаг распространения констант для AVR-инструкции (мутирует `regs`).

### Функция `_detect_saved_and_fp(insns: Sequence[Any]) -> Tuple[Set[int], Set[int], bool, int]`

Определяет прологовые/эпилоговые push/pop и стековый фрейм на Y.

### Функция `_compute_ret_candidates(insns: Sequence[Any], saved_regs: Set[int], has_fp: bool) -> Set[int]`

Оценивает, какие регистры из r22..r25 могли быть вычислены как возвращаемое значение.

### Функция `ops_reg(ins: Any, idx: int) -> Optional[int]`

### Функция `analyze_function_dataflow(func_addr: str, insns: Sequence[Any], label_to_addr: Dict[str, int], *, flash_bytes: Optional[Dict[int, int]]=None) -> FunctionDataFlow`

Выполняет forward constant propagation и backward liveness для одной AVR-функции.

### Функция `infer_function_signature(df: FunctionDataFlow, *, caller_ret_reads_mask: int=0, has_callers: bool=False, func_name: str='') -> FunctionSignature`

Выводит C-прототип AVR-GCC ABI по результатам Data-Flow и точкам вызова.

## `core.analysis.deep_passes`

> Модуль:
> Проходы глубокого статического анализа AVR (Stage 6B, без Qt):
>
> 1. `DataFlowAndAbiPass` — распространение констант и liveness, расшифровка
>    битовых масок SFR (`format_bitmask`), уточнение UART `UBRR` и вложенных
>    задержек `_delay_ms`, polling-циклы и находки `wdt_busy_wait`, вывод
>    сигнатур AVR-GCC ABI и аннотация константных аргументов на вызовах.
> 2. `StructuresAndTablesPass` — детектор `switch/case` (`ijmp`/таблица переходов
>    и каскады `cpi+breq`), стековые фреймы и `struct` по `ldd`/`std` (`Y+k`/`Z+k`),
>    а также константные таблицы во Flash (`PROGMEM` через `lpm`/`elpm`).

Константы модуля: `_MAX_SWITCH_CASES = 64`, `_MAX_PROGMEM_BYTES = 128`, `_PRINTABLE_MIN = 32`, `_PRINTABLE_MAX = 126`

### Функция `_label_addr_ints(ctx: AnalysisContext) -> Dict[str, int]`

### Функция `_fmt_const_arg(val: int, width: int, string_by_addr: Dict[int, str]) -> str`

### Класс `DataFlowAndAbiPass(AnalysisPass)`

Проход 4: Data-Flow (константы + liveness), SFR-маски, polling/WDT, AVR-GCC ABI.

#### Метод `run(self, ctx: AnalysisContext) -> None`

#### Метод `_annotate_sfr_masks(self, ctx: AnalysisContext, insns: List[ParsedInsn], df: FunctionDataFlow) -> None`

#### Метод `_detect_uart_from_df(self, ctx: AnalysisContext, fn_addr: str, insns: List[ParsedInsn], df: FunctionDataFlow) -> None`

#### Метод `_detect_nested_delay(self, ctx: AnalysisContext, fn_addr: str, insns: List[ParsedInsn], df: FunctionDataFlow, lbl_ints: Dict[str, int]) -> None`

Распознаёт 2- и 3-уровневый цикл `_delay_ms` (`avr-libc`).

#### Метод `_lookup_loop_init_regs(insns: List[ParsedInsn], loop_idx: int, regs: Tuple[int, ...]) -> Optional[Tuple[int, ...]]`

#### Метод `_detect_polling_and_wdt(self, ctx: AnalysisContext, fn_addr: str, insns: List[ParsedInsn], lbl_ints: Dict[str, int]) -> None`

### Класс `StructuresAndTablesPass(AnalysisPass)`

Проход 6: switch/case (`ijmp` и `cpi+breq`), структуры (`ldd`/`std`) и PROGMEM-таблицы (`lpm`).

#### Метод `run(self, ctx: AnalysisContext) -> None`

#### Метод `_detect_table_switches(self, ctx: AnalysisContext, fn_name: str, insns: List[ParsedInsn], df: FunctionDataFlow, lbl_ints: Dict[str, int], raw_byte_map: Dict[int, int]) -> None`

#### Метод `_detect_cascade_switches(self, ctx: AnalysisContext, fn_name: str, insns: List[ParsedInsn], lbl_ints: Dict[str, int]) -> None`

Находит каскад `cpi rX, C1; breq L1; cpi rX, C2; breq L2; ...` (>= 3 ветки).

#### Метод `_detect_frames_and_structs(self, ctx: AnalysisContext) -> None`

#### Метод `_detect_progmem_tables(self, ctx: AnalysisContext, raw_byte_map: Dict[int, int], label_addr_set: Set[int]) -> None`

### Функция `_collect_raw_bytes(ctx: AnalysisContext) -> Dict[int, int]`

### Функция `_read_flash_bytes(ctx: AnalysisContext, raw_byte_map: Dict[int, int], start: int, max_len: int) -> bytes`

### Функция `_trim_progmem_slice(raw: bytes, base: int, label_addrs: Set[int], code_addrs: Set[int]) -> bytes`

## `core.analysis.device_desc`

> Модуль:
> Безопасная загрузка официальных описаний микроконтроллеров и периферии
> в форматах **ATDF** (Microchip/Atmel AVR) и **CMSIS-SVD** (ARM Cortex-M / RISC-V)
> (Stage 6C, без Qt, только stdlib Python).
>
> Безопасность XML:
> - Ограничение размера файла (`MAX_DESC_FILE_BYTES = 32 МБ`).
> - Ограничение размера и глубины (в т.ч. `dim <= 256` для SVD-массивов регистров).
> - Жёсткая блокировка `<!DOCTYPE` и `<!ENTITY` до вызова `ElementTree` (защита
>   от XXE и XML-бомб / billion laughs).

Константы модуля: `MAX_SVD_DIM = 256`

### Класс `BitFieldDesc`

#### Метод `effective_mask(self) -> int`

### Класс `RegisterDesc`

#### Метод `full_name(self) -> str`

### Класс `InterruptDesc`

### Класс `DeviceDescription`

Унифицированное представление описаний регистров из ATDF или SVD.

#### Метод `lookup_address(self, addr: int) -> Optional[RegisterDesc]`

#### Метод `lookup_io(self, io_addr: int) -> Optional[RegisterDesc]`

#### Метод `format_value(self, reg: RegisterDesc, value: int) -> str`

Расшифровывает битовые поля регистра по описанию ATDF/SVD.

#### Метод `merge_into_hardware_defs(self, base: HardwareDefs) -> HardwareDefs`

Возвращает копию `HardwareDefs`, дополненную регистрами и битами из ATDF/SVD. Уже существующие записи (с распиновкой Arduino/описаниями) сохраняют метаданные порта, а отсутствующие регистры добавляются.

#### Метод `format_summary(self) -> str`

### Функция `_parse_int_opt(val: Optional[str]) -> Optional[int]`

### Функция `_strip_ns(tag: str) -> str`

### Функция `_clean_text(text: Optional[str]) -> str`

### Функция `_safe_parse_xml(raw: bytes) -> ET.Element`

### Функция `_mask_to_offset_width(mask: int) -> Tuple[int, int]`

### Функция `parse_atdf(raw: bytes, *, source_path: str='') -> DeviceDescription`

Разбирает Microchip/Atmel ATDF XML.

### Функция `_child_text(el: ET.Element, name: str) -> str`

### Функция `_parse_svd_fields(reg_el: ET.Element) -> Tuple[BitFieldDesc, ...]`

### Функция `_parse_svd_registers(regs_el: Optional[ET.Element], default_size_bits: int) -> List[Tuple[str, int, int, str, str, Tuple[BitFieldDesc, ...]]]`

### Функция `parse_svd(raw: bytes, *, source_path: str='') -> DeviceDescription`

Разбирает CMSIS-SVD XML (ARM Cortex-M / RISC-V) с поддержкой `derivedFrom`.

### Функция `load_device_description(path: str | Path) -> DeviceDescription`

Автоматически определяет ATDF или SVD и безопасно загружает описание МК.

## `core.analysis.firmware_diff`

> Модуль:
> Бинарный diff двух прошивок и «вычитание пустого скетча» Arduino
> (Stage 6C, без Qt).
>
> 1. Побайтовый diff (`diff_firmware_files` / `diff_firmware_images`) — загружает
>    `.hex`/`.bin`/`bytes` через `core.hex_utils.load_firmware_image` (с защитой
>    от OOM), считает статистику сходства и группирует различия в компактные
>    регионы `DiffRegion` (с опциональным пропуском стёртой Flash `0xFF`).
> 2. Функциональный diff / «вычитание пустого скетча» (`diff_disasm_functions`) —
>    строит позиционно-независимый отпечаток (SHA-256) каждой функции из ASM
>    (с нормализацией абсолютных адресов `call`/`rjmp`/`lds`/`sts` и сохранением
>    SFR и констант), классифицирует функции целевой прошивки на:
>    - `"base_exact"` — идентична функции из базового скетча/прошивки (ядро/библиотека);
>    - `"modified"` — похожа (Jaccard по биграммам `>= 0.85`), но есть изменения;
>    - `"user_code"` — отсутствует в базе (уникальный пользовательский код).
> 3. `apply_subtraction_to_db` — помечает функции тегами `base_sketch`/`library`/
>    `user_code`/`modified` в `AnalysisDB` (слой `"auto"`, одной транзакцией).

### Класс `DiffRegion`

#### Метод `length(self) -> int`

### Класс `BinaryDiffReport`

#### Метод `similarity_pct(self) -> float`

#### Метод `format_summary(self) -> str`

#### Метод `to_dict(self) -> Dict[str, Any]`

### Функция `_image_to_byte_map(img: FirmwareImage) -> Dict[int, int]`

### Функция `_fmt_preview(bmap: Dict[int, int], start: int, end: int, limit: int=12) -> str`

### Функция `diff_firmware_images(base_img: FirmwareImage, target_img: FirmwareImage, *, base_label: str='base', target_label: str='target', ignore_erased: bool=True, merge_gap: int=4, max_regions: int=2000) -> BinaryDiffReport`

Сравнивает два загруженных `FirmwareImage` побайтно с объединением близких различий.

### Функция `diff_firmware_files(base_source: Union[str, Path, bytes, bytearray], target_source: Union[str, Path, bytes, bytearray], *, ignore_erased: bool=True, merge_gap: int=4, max_regions: int=2000) -> BinaryDiffReport`

Загружает два `.hex`/`.bin` файла (или `bytes`) и выполняет побайтовый diff.

### Класс `FunctionFingerprint`

### Класс `FunctionDiffEntry`

### Класс `FunctionDiffReport`

#### Метод `base_share_pct(self) -> float`

#### Метод `format_summary(self) -> str`

### Функция `_norm_asm_insn(mnem: str, ops_raw: str, *, sram_start: int=256) -> str`

### Функция `fingerprint_asm_functions(raw_asm: str, *, known_names: Optional[Dict[str, str]]=None, sram_start: int=256) -> List[FunctionFingerprint]`

Извлекает позиционно-независимые отпечатки всех функций из ASM-листинга.

### Функция `_bigrams(toks: Sequence[str]) -> Counter[Tuple[str, str]]`

### Функция `_jaccard(a: Counter[Tuple[str, str]], b: Counter[Tuple[str, str]]) -> float`

### Функция `diff_disasm_functions(base_asm: str, target_asm: str, *, base_label: str='empty_sketch', target_label: str='target', base_db: Optional[AnalysisDB]=None, target_db: Optional[AnalysisDB]=None, near_threshold: float=0.8, min_near_insns: int=5, sram_start: int=256) -> FunctionDiffReport`

Сравнивает функции двух ASM-листингов («вычитание пустого скетча»).

### Функция `apply_subtraction_to_db(db: AnalysisDB, report: FunctionDiffReport, *, propagate_names: bool=True) -> Dict[str, int]`

Помечает функции в `AnalysisDB` (слой `'auto'`) по результатам вычитания базового скетча. Если у совпавшей функции в базе есть осмысленное имя (не `sub_*`), опционально переносит его в слой `'auto'`.

## `core.analysis.flow_graphs`

> Модуль:
> Графы реформы R6: вызовы, прерывания и блок-схема алгоритма функции.
>
> Чистые данные поверх `IRProgram` (без Qt и без ASM-текста): существующий
> `GraphWidget` умеет рисовать `GraphData`, поэтому эти билдеры отдают тот же
> тип — GUI просто переключает источник данных (Call / Interrupts / CFG).
>
> - Граф вызовов: корень reset + все функции, рёбра — прямые вызовы и
>   разрешённые IR косвенные цели; рекурсивные функции помечены.
> - Граф прерываний: корень — вектор (`vecN NAME`), узел — обработчик,
>   дальше транзитивные вызовы обработчика. Пустой вектор (reti-заглушка)
>   честно показан без обработчика.
> - Блок-схема функции: базовые блоки CFG внутри одной функции с типами
>   рёбер (fallthrough/branch/skip/call/return) и обратными рёбрами циклов.
>
> Ни один граф не утверждает достижимость недостижимого кода: источники —
> множества функций и рёбра IR, уже проверенные reachability-анализом.

### Функция `_addr_hex(address: int) -> str`

### Функция `_node_id(entry: int) -> str`

### Функция `_function_nodes_and_edges(program: IRProgram) -> tuple[dict[str, GraphNode], list[GraphEdge]]`

### Функция `_is_recursive(program: IRProgram, entry: int) -> bool`

Прямая/непрямая рекурсия через достижимые вызовы из entry (bounded DFS).

### Функция `build_ir_call_graph(program: IRProgram) -> GraphData`

Граф вызовов из IR (в отличие от ASM-графа не зависит от AnalysisDB).

### Функция `build_interrupt_graph(program: IRProgram) -> GraphData`

Вектор прерывания → обработчик → транзитивные вызовы.

### Функция `_edge_kind(program: IRProgram, function: Any, address: int, successor: int) -> str`

### Функция `build_cfg_blocks(program: IRProgram, entry: int) -> dict[str, Any]`

Базовые блоки и рёбра CFG одной функции (данные блок-схемы).

### Функция `_block_title(instructions: list[dict[str, Any]]) -> str`

### Функция `build_cfg_graph(program: IRProgram, entry: int) -> GraphData`

Блок-схема функции как GraphData для существующего GraphWidget.

## `core.analysis.heuristic_cpp`

> Модуль:
> Эвристический трек: полная программа любой ценой, честно.
>
> Строгий лифтер (`ir_native_cpp`) отказывается лифтить недоказуемое
> (fallback_ir / native_partial с TODO). Эвристический движок собирает из
> того же IR *полную* C++-программу: доказанные тела берутся как есть,
> недоказанное досочивается регистровой транслитерацией (`arduino_semantic`
> как библиотека приёмов). Каждое отклонение от доказанного пути фиксируется
> в `guesses` (адрес, приём, уверенность) и помечается в коде `GUESS <приём>`.
> Файл целиком — UNVERIFIED: полнота здесь не доказательство.
>
> Приёмы (techniques):
> - ``strict_lift`` — тело из строгого лифтера без TODO (уверенность high);
> - ``sem_transliteration`` — регистровая транслитерация fallback/partial
>   функции целиком (medium): семантика регистров и флагов — модель,
>   а не доказательство; сигнатура — по live-in ABI-регистрам;
> - ``sem_isr_plain`` — тело ISR обычной функцией (medium): в скетче это
>   станет ``ISR(...)``, здесь вектор не доказан;
> - ``stub_body`` — пустая функция без инструкций (low), тело не выдумывается.
> - ``progmem_table`` — Z-арифметика lpm свёрнута в именованную таблицу
>   `static const uint8_t table[] PROGMEM` (medium);
> - ``sram_counter`` — ISR-инкрементируемый 16-битный счётчик назван
>   `ticks`/`countdown` (medium), байтовые доступы переписаны на него;
> - ``sram_coalesce`` / ``sram_name`` — смежные SRAM-байты слиты в массив
>   `g_sram_0x…[]`, одиночные переименованы (medium/low);
> - ``isr_frame_fold`` — push/pop и SREG-сохранение ISR свёрнуты (medium).

Константы модуля: `HEURISTIC_GENERATOR = 'heuristic_cpp'`, `HEURISTIC_GENERATOR_VERSION = '1'`, `HEURISTIC_MARKER = '// RECONSTRUCTION_STATUS: HEURISTIC_UNVERIFIED'`, `_CONFIDENCE = {'high': 0.9, 'low': 0.25, 'medium': 0.55}`, `_SRAM_TOKEN = '(?:__sram_0x([0-9A-Fa-f]+)|\\*\\(\\(volatile uint8_t \\*\\)\\s*(0x[0-9A-Fa-f…`

### Класс `Guess`

#### Метод `as_dict(self) -> dict[str, Any]`

### Класс `HeuristicResult`

#### Метод `has_todo(self) -> bool`

#### Метод `as_dict(self) -> dict[str, Any]`

### Функция `_isr_unflagged(program: Any) -> Any`

Копия программы со снятым is_isr (иначе лифтер отказывает ISR-функциям).

### Функция `_fn_name(entry: int) -> str`

### Функция `_stub_definition(proto: str, addr: int, reason: str) -> str`

Пустое определение-заглушка по прототипу исключённой функции.

### Функция `build_heuristic_cpp(program: Any, *, f_cpu: int=0, user_only: bool=True, classification: Any=None) -> HeuristicResult`

Полная (эвристическая) C++-программа по IRProgram. Никогда не падает молча: каждая функция получает тело, каждое отклонение — запись в guesses.

### Функция `_try_int(token: Any) -> Optional[int]`

### Функция `_flash_byte(program: Any, address: int) -> Optional[int]`

### Функция `_rename_proto_params(ln: str) -> str`

Имена параметров in_rN в прототипах -> arg/arg_hi/arg_rN (как в телах).

### Функция `_polish_section(text: str) -> str`

Читаемая чистка тела секции (сигнатура + тело в скобках).

### Функция `_fold_isr_frame(section: str) -> tuple[str, bool]`

Убрать push/pop стековой рамки транслитерации и SREG-сейв ISR.

### Функция `_detect_progmem_table(program: Any, entry: int) -> Optional[dict[str, Any]]`

Паттерн: andi idx,mask; …; lpm rD,Z при Z = base+idx (шаг 1).

### Функция `_simulate_z_step_full(mnemonic: str, ops: list[str], regs: dict[int, int], carry: int) -> Optional[tuple[dict[int, int], int]]`

Конкретная симуляция Z-вычисления; None — шаг вне семейства.

### Функция `_rewrite_progmem_section(section: str, entry: int, table_name: str, info: Mapping[str, Any]) -> Optional[str]`

### Функция `_detect_sram_claims(program: Any, texts: list[str]) -> tuple[dict[int, dict[str, Any]], list[Guess]]`

### Функция `_sram_addr_of(match: re.Match) -> Optional[int]`

### Функция `_sram_read_expr(info: Mapping[str, Any]) -> str`

### Функция `_transform_sram_text(text: str, refs: Mapping[int, Mapping[str, Any]]) -> str`

### Функция `_transform_sram_decls(lines: list[str], refs: Mapping[int, Mapping[str, Any]]) -> list[str]`

## `core.analysis.ir_listing`

> Модуль:
> Тексты вкладок «ASM-скелет» и «IR-скелет» по программе из ``ir_program``.
>
> Это инвентаризация достижимого кода, а не доказательство эквивалентности.

Константы модуля: `_ALU_SYMBOLS = {'adc': '+', 'add': '+', 'and': '&', 'andi': '&', 'cbr': '& ~', 'cp': '-', 'c…`, `_CONDITIONS = {'brcc': '!C', 'brcs': 'C', 'breq': 'Z', 'brge': '!S', 'brhc': '!H', 'brhs': …`

### Класс `_Names`

Имена регистров периферии и функций для комментариев.

#### Метод `__init__(self, program: IRProgram)`

#### Метод `io(self, address: Optional[int]) -> str`

#### Метод `mem(self, address: Optional[int]) -> str`

#### Метод `target(self, address: Optional[int]) -> str`

### Функция `_table_targets(function: IRFunction, address: int, names: _Names) -> str`

Куда ведёт ``ijmp``/``eijmp`` по таблице: ветви ``switch`` или конструкторы.

### Функция `_reg_list(registers: Iterable[str]) -> str`

### Функция `_effect_label(effect: Mapping[str, Any], names: _Names) -> str`

### Функция `_memory_note(record: Mapping[str, Any], names: _Names) -> str`

### Функция `describe_operation(record: Mapping[str, Any], names: _Names) -> str`

Операция инструкции в виде присваивания с шириной значения.

### Функция `_hypothesis(function: IRFunction, hypotheses: Mapping[int, str]) -> str`

### Функция `_function_header(function: IRFunction, program: IRProgram, names: _Names, hypotheses: Mapping[int, str]) -> List[str]`

### Функция `_title_lines(program: IRProgram, kind: str, status: str) -> List[str]`

### Функция `_label(function: IRFunction, address: int) -> str`

### Функция `_label_line(function: IRFunction, address: int, program: IRProgram) -> str`

Метка; для общего с другой функцией кода указывает её имя.

### Функция `_asm_status(function: IRFunction, program: IRProgram) -> str`

### Функция `_ir_status(function: IRFunction, issues: Mapping[int, str]) -> str`

### Функция `render_asm_skeleton(program: IRProgram, hypotheses: Optional[Mapping[int, str]]=None) -> str`

Инвентаризация достижимого кода по функциям.

### Функция `render_ir_listing(program: IRProgram, issues: Mapping[int, str], problems: Sequence[str]=(), hypotheses: Optional[Mapping[int, str]]=None) -> str`

IR по функциям: операция, флаги, память; непереводимое помечено ``!!``.

## `core.analysis.ir_native_cpp`

> Модуль:
> Native C++ лифтер: читаемый C++ без VM для функций, где это
> доказуемо; остальное — документированный отказ. Не универсальный декомпилятор:
> покрытие наращивается по фикстурам, а не обещается для произвольной прошивки.
>
> Модель (fail-closed):
> - регистры лифтятся в именованные живые интервалы (SSA-подобно): версия от
>   инструкции-определения — `v_0xADDR_rN`, ABI-вход — `in_rN` (r18..r25, r1),
>   на стыке блоков с разными входящими версиями — join-переменная
>   `j_0xADDR_rN` с копиями на концах предшественников (только для регистров,
>   живых на входе блока; в конструкциях копии ставятся на путях,
>   реализующих поглощённые рёбра, — конец тела цикла, рукава if, после
>   конструкции на пути выхода). Флаг переноса C — та же версионируемая
>   псевдо-переменная с суфиксом `_C`: adc/sbc/sbci/cpc/rol/ror лифтятся, C
>   на входе не определён, вызов и mul-семейство его убивают. Чтения
>   доказываются must-defined анализом (ABI-входные r18..r25 на входе заданы,
>   caller-saved после вызова — нет, r1 — нулевой регистр ABI), недоказанное
>   чтение — TODO `native_partial`;
> - возвращаемые значения по AVR ABI (r24 / r24:r25 / r24,r25,r22,r23) — при
>   доказанной записи на всех `ret` (must-defined без входного множества);
> - поток управления: структурирование одно-входных регионов с одним обратным
>   ребром (do-while / while / if-else / if-skip / for(;;)) — только при строгих
>   проверках замкнутости региона (нет входов извне и выходов наружу, кроме
>   собственных рёбер конструкции); всё остальное — goto-блоки с метками по
>   адресам (goto вместо выдуманных структур разрешён);
> - условие ветвления доказывается только по непосредственному образцу
>   cp/cpi/tst в том же базовом блоке (флаги не трогают не-флаговые инструкции,
>   но перезапись операндов и метки входа в блок образец сбрасывают);
> - прямые вызовы известных функций → `fn_0xADDR();`, callee в fallback → TODO;
> - push/pop моделируются явным стеком (семантика сохранена буквально);
> - статичная SRAM (lds/sts) → глобалы `__sram_0xAAAA`; именованные SFR
>   (in/out/sbi/cbi) → присваивания по именам avr-libc.
>
> Статусы: native_ok | native_partial (TODO внутри) | fallback_ir
> (тело не эмитится, только комментарий с причиной). Целиком отказываются:
> ISR и reset-вектор, рекурсия, косвенные вызовы/переходы (исключение —
> покрытые таблицей переходов ijmp/eijmp: тела ветвей лифтятся,
> inline-таблицы и jmp в __tablejump2__-хелпер при доказанной границе
> cpi+brsh/brlo, неизменённом индексе, whitelist-арифметике Z и строгой
> форме тела хелпера диспетчеризируются switch'ом по порядку записей
> таблицы), доступ по указателю (ld/st X/Y/Z), timed-регистры

Константы модуля: `STATUS_OK = 'native_ok'`, `STATUS_PARTIAL = 'native_partial'`, `STATUS_FALLBACK = 'fallback_ir'`, `_CARRY_REG = 32`, `_TYPE_BY_WIDTH = {0: 'void', 1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t'}`, `_ABI_ARG_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)`, `_STACK_HELPER = ['static uint8_t __native_stack[512];', 'static unsigned __native_sp = 0;', '…`

### Функция `_hex(address: int) -> str`

### Функция `_reg(token: Any) -> Optional[int]`

### Функция `_num(token: Any) -> Optional[int]`

### Функция `_imm8(value: int) -> str`

### Функция `_fn_name(entry: int) -> str`

### Класс `NativeLiftResult`

### Функция `_sfr_maps(mcu_type: str) -> tuple[dict[int, str], dict[int, str]]`

(data-адреса -> имя, io-адреса -> имя) как в регистровом скане evidence.

### Функция `_insns_of(program: Any, entry: int) -> list[tuple[int, str, list[str]]]`

### Функция `_resolve_target(token: str, name_to_entry: dict[str, int]) -> Optional[int]`

### Функция `_call_graph(program: Any, insns_by_entry: dict[int, list], name_to_entry: dict[str, int]) -> dict[int, set[int]]`

### Функция `_recursive_entries(graph: dict[int, set[int]]) -> set[int]`

### Функция `_sfr_name(mnemonic: str, ops: list[str], data_map: dict[int, str], io_map: dict[int, str]) -> Optional[str]`

### Функция `_classify(program: Any, entry: int, insns: list, data_map: dict[int, str], io_map: dict[int, str], recursive: set[int], covered_jumps: frozenset=frozenset()) -> Optional[str]`

Причина fallback_ir или None, если функция лифтится (ok/partial).

### Функция `_result_pattern(mnemonic: str, ops: list[str]) -> Optional[_Pattern]`

Образец ``res``: Z/N — от результата в dst (rhs не используется).

### Функция `_pattern_of(mnemonic: str, ops: list[str]) -> Optional[_Pattern]`

Образец, который ставит инструкция cp/cpi/tst (None — не ставит).

### Функция `_cond_expr(kind: str, lhs: str, rhs: Optional[str]) -> str`

### Функция `_branch_condition(mnemonic: str, ops: list[str], pattern: Optional[_Pattern], resolve: Any=None) -> tuple[str, Optional[str]]`

(режим, c-выражение): режим goto | always | never | todo.

### Функция `_lpm_parts(ops: list[str]) -> Optional[tuple[int, bool]]`

(регистр-результат, Z+) для форм lpm: rD, Z | rD, Z+ | Z | Z+ | (пусто=r0,Z).

### Функция `_dest_regs(mnemonic: str, ops: list[str]) -> set[int]`

Регистры, записываемые инструкцией (для сброса образца флагов).

### Класс `_FnEmit`

### Функция `_def_use(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]`

(записи, чтения) регистров для поддерживаемых инструкций.

### Функция `_function_edges(insns: list, name_to_entry: dict[str, int], program: Any) -> tuple[dict[int, int], set[int]]`

(внутренние рёбра индекс->индекс, индексы вызовов/хвостовых переходов в другие функции — они клабрят caller-saved и не имеют преемника).

### Функция `_cfg_blocks(insns: list, edges: dict[int, int], call_like: set[int])`

Базовые блоки CFG функции: (blocks, block_of, succs, preds, reachable).

### Функция `_must_defined(insns: list, edges: dict[int, int], call_like: set[int], entry_defined: frozenset, call_captures: Optional[dict[int, set[int]]]=None) -> list[set[int]]`

Must-defined анализ по базовым блокам: для каждой инструкции множество регистров, определённых на ВСЕХ путях к ней. Вызовы сносят caller-saved; ``call_captures`` — return-регистры доказанного callee (захват результата вызова определяет их, как в переименовании), индекс -> множество регистров.

### Функция `_return_width(insns: list, edges: dict[int, int], call_like: set[int]) -> int`

Ширина возвращаемого значения (0/1/2/4 байта) по доказанной записи return-регистров на всех ret (must-defined без входного множества).

### Класс `_Renamer`

SSA-подобное переименование регистров в именованные живые интервалы.

#### Метод `name_of(self, vid: tuple, insns: list) -> str`

### Функция `_build_renamer(insns: list, edges: dict[int, int], call_like: set[int], cfg: tuple, statuses: dict[int, str], widths: dict[int, int], resolve_target: Any, function_addrs: Any, own_width: int=0) -> _Renamer`

Живые интервалы по CFG: версии определений + join на стыках блоков.

### Функция `_lift_function_body(program: Any, entry: int, insns: list, statuses: dict[int, str], name_to_entry: dict[str, int], data_map: dict[int, str], io_map: dict[int, str], widths: dict[int, int], switch_cases: dict[int, list[int]], renamed: bool=False, switch_ordered: Optional[dict[int, list[int]]]=None, semantic: bool=False, param_regs: Optional[dict]=None, own_params: Optional[list]=None) -> tuple[_FnEmit, list[str]]`

### Функция `_lift_memory_op(emit: _FnEmit, site: str, mnemonic: str, ops: list[str], data_map: dict[int, str], io_map: dict[int, str], out: list[str], todo: Any, before_name: Any=None, def_name: Any=None) -> None`

### Функция `lift_program(program: Any, semantic: bool=False) -> NativeLiftResult`

Весь набор функций IRProgram -> (код, статусы). Детерминированно.

## `core.analysis.ir_program`

> Модуль:
> Программа на уровне IR: точки входа по таблице векторов и разбиение на функции.
>
> Основа — reachability-анализ ASM без отсечения ветвей (``asm_reachability``).
> Из этой же структуры строятся скелеты (``ir_listing``) и треки плана v2
> (``ir_native_cpp``, ``heuristic_cpp``, ``pseudo_c``).

### Функция `is_branch(mnemonic: str) -> bool`

### Функция `record_address(record: Mapping[str, Any]) -> int`

### Функция `record_target(record: Mapping[str, Any]) -> Optional[int]`

### Функция `is_restart(record: Mapping[str, Any]) -> bool`

Переход или вызов на адрес 0 из кода программы: программный перезапуск.

### Функция `call_target(record: Mapping[str, Any]) -> Optional[int]`

Цель вызова. ``rcall .+0`` (резервирование стека) и перезапуск — не вызовы функций.

### Функция `instruction_size_at(address: int, records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int]) -> int`

Длина инструкции по адресу (для пропусков ``cpse``/``sbrs`` и т.п.).

### Функция `successor_addresses(address: int, records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int], indirect: Optional[Mapping[int, List[int]]]=None) -> List[int]`

Преемники инструкции внутри функции (вызовы не раскрываются).

### Класс `IRFunction`

### Класс `IRVector`

### Класс `IRProgram`

#### Метод `has_indirect(self, function: IRFunction) -> bool`

В функции есть вызов или переход по указателю (не таблица переходов).

#### Метод `callees_of(self, entry: int) -> Set[int]`

Прямые вызовы функции и, если есть вызовы по указателю, все их цели.

#### Метод `labels_for(self, function: IRFunction) -> Set[int]`

Адреса внутри функции, на которые есть переход (нужны метки).

### Функция `_function_body(records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int], entry: int, tables: JumpTables, boundaries: Optional[Set[int]]=None) -> Tuple[List[int], Dict[int, List[int]]]`

Адреса функции и ветви её таблиц переходов: цели зависят от того, какие switch в ней есть.

### Функция `_register_prologue_returns(insns, tables: JumpTables) -> None`

``-mcall-prologues``: ``ijmp`` в конце ``__prologue_saves__`` возвращается к вызвавшему.

### Функция `_indirect_targets(insns, flash, records, reset: int, table_end: int, flash_size: int, tables) -> Dict[int, int]`

Кандидаты для ``icall``: значение указателя -> вызываемая функция.

### Функция `_recursive_functions(functions: Mapping[int, IRFunction]) -> Set[int]`

### Функция `build_ir_program(raw_asm: str, *, mcu_type: str, f_cpu: int, function_names: Optional[Mapping[int, str]]=None) -> IRProgram`

Разбирает ASM AVR от вектора reset и обработчиков прерываний и делит код на функции.

## `core.analysis.pin_explorer`

> Модуль:
> Символьное исполнение AVR для поиска пинов (отчёт строит ``pin_usage``).
>
> Код исполняется от reset и обработчиков прерываний. Известные байты вычисляются
> точно (в том числе таблицы пинов Arduino во flash, поэтому находятся и встроенные
> компилятором ``pinMode``/``digitalWrite``). Значения входов, таймеров и принятых
> данных неизвестны: тогда проверяются обе ветви. Результат — события вида
> «бит порта записан» или «пин выбран неизвестным номером» с местами в коде.

Константы модуля: `_VALUES_PER_LOCATION = 32`, `_STARTUP_VALUES = 4096`, `_STATES_PER_POINT = 512`, `_GROUPS = 48`, `_KEY_VALUES = 8`, `_MAX_STEPS = 1500000`, `_FUNCTION_BUDGET = 20000`, `_MAX_DEPTH = 24`, `_ISR_STACK = 65280`, `_CALL_CLOBBERED = (0, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31)`, `_POINTERS = {'X': 26, 'Y': 28, 'Z': 30}`

### Класс `Peripherals(NamedTuple)`

Выводы аппаратных блоков семейства AVR; регистры — адреса в памяти данных.

### Функция `_port(letter: str, bits=range(8)) -> tuple`

### Функция `_compare(*outputs: Tuple[str, int]) -> tuple`

Биты COMnA1:0, COMnB1:0, COMnC1:0 регистра TCCRnA и управляемые ими выводы.

### Класс `Sym(NamedTuple)`

### Функция `_parts(v: Value) -> tuple`

### Функция `_make(zeros: int, ones: int, same: int=0, inv: int=0, origin: Optional[int]=None, flash: bool=False) -> Value`

### Функция `_flash(v: Value) -> bool`

### Функция `_unknown(*values: Value) -> Sym`

### Функция `_logic(op: str, a: Value, b: Value) -> Value`

### Функция `_join(a: Value, b: Value) -> Value`

### Функция `_covers(general: Value, value: Value) -> bool`

### Функция `_flag_z(v: Value) -> Optional[int]`

### Функция `_bit(v: Value, bit: int) -> Optional[int]`

### Класс `_Frame(NamedTuple)`

### Класс `_State`

#### Метод `__init__(self, root: int, base: dict, sp: int, main: bool=False)`

#### Метод `copy(self) -> '_State'`

#### Метод `snapshot(self) -> tuple`

### Функция `_widen(value: Value) -> Value`

### Класс `_Point`

Что уже встречалось в точке слияния.

#### Метод `__init__(self)`

#### Метод `few(self, register: int) -> bool`

Регистр принимал здесь мало значений: это не счётчик вроде миллисекунд.

#### Метод `key_of(self, regs) -> tuple`

#### Метод `nearest(self, key: tuple) -> tuple`

Группа, отличающаяся в основном регистрами-счётчиками.

#### Метод `too_many(self, location: int, value: Value, limit: int) -> bool`

### Класс `Explorer`

#### Метод `__init__(self, insns: Dict[int, Instruction], flash: Dict[int, int], hw, isr_roots: List[int], should_stop: Optional[Callable[[], bool]]=None, chip: Peripherals=M328, return_size: int=2)`

#### Метод `_join_points(self) -> Set[int]`

#### Метод `_knowledge(self) -> Set[tuple]`

То, что проход сообщает следующему.

#### Метод `run(self) -> None`

#### Метод `_explore(self, root: int, state: _State, isr_writes: Set[int]) -> None`

#### Метод `_visit(self, pc: int, st: _State, visited: Dict[tuple, '_Point']) -> Optional[_State]`

#### Метод `_absorb(self, point: '_Point', template: _State, snapshot: tuple) -> _State`

Объединяет состояние с группой. Разные сохраняемые по ABI регистры (там номера пинов и счётчики коротких циклов) по возможности не смешиваются.

#### Метод `_lookup(self, st: _State, address: int) -> Value`

#### Метод `_protected(self, address: int) -> bool`

Константа после старта: запись по неизвестному адресу её не меняет (буферы — не она).

#### Метод `_state_covers(self, general: _State, st: _State) -> bool`

#### Метод `_merge_into(self, merged: _State, snapshot: tuple) -> None`

#### Метод `_event(self, key: tuple, pc: int, st: _State) -> None`

#### Метод `_consume(self, value: Value, pc: int, st: _State, mask: int=255) -> None`

Значение из PINx использовано: эти биты действительно читаются.

#### Метод `_read(self, address: int, pc: int, st: _State) -> Value`

#### Метод `_write(self, address: int, value: Value, pc: int, st: _State) -> None`

#### Метод `_stored(self, cell: Optional[int]) -> Set[int]`

Все константы, которые программа кладёт в ячейку SRAM; пусто, если бывает и другое.

#### Метод `_resolve_pointer(self, low: Value, high: Value) -> Tuple[Value, Value]`

Неизвестный в прерывании указатель: если кроме 0 в нём бывает один адрес — берём его.

#### Метод `_resolve_mask(self, value: Value, other: Value) -> Value`

Маска бита, сохранённая в переменной, когда вторая сторона операции — регистр порта.

#### Метод `_channel(self, st: _State) -> Optional[int]`

Выбранный вход АЦП; None, если он неизвестен или это не одиночный вход.

#### Метод `_port_write(self, address: int, value: Value, pc: int, st: _State) -> None`

#### Метод `_access(self, pointer: Value, high: Value, pc: int, st: _State, value: Optional[Value]) -> Value`

Чтение (value is None) или запись по указателю.

#### Метод `_looks_like_port_write(self, pc: int, st: _State) -> bool`

``*p |= mask`` по указателю, прочитанному из переменной, а не вычисленному: так меняют порт, выбранный во время работы (массивы элементов это не делают).

#### Метод `_loaded_from_memory(self, pair: int, pc: int, stack: tuple) -> bool`

Пара регистров перед pc получена чтением памяти (возможно, в вызывающей функции).

#### Метод `_loop_exit(self, st: _State, pc: int) -> None`

Выход из счётного цикла (Z = 1 после dec/subi/sbiw): счётчик равен нулю.

#### Метод `_fork(self, st: _State, target: int, work: list) -> None`

#### Метод `_call(self, target: int, pc: int, ret: int, st: _State) -> Optional[int]`

#### Метод `_pure_inputs(self, entry: int) -> Tuple[int, ...]`

Аргументы вычислительной функции (без памяти и портов) с ветвлениями.

#### Метод `_is_pure(self, entry: int) -> bool`

#### Метод `_skip_function(self, target: int, st: _State) -> None`

#### Метод `_abandon(self, st: _State) -> int`

Выйти из функции без пинов, разбор которой не заканчивается (malloc).

#### Метод `_may_touch_pins(self, entry: int) -> bool`

Может ли функция (с вызываемыми) обращаться к пинам — по коду, без исполнения.

#### Метод `_is_prologue_save(self, address: Optional[int]) -> bool`

__prologue_saves__ из libgcc: push ..., выделение кадра и ijmp (eijmp) обратно.

#### Метод `_clobber_call(self, st: _State) -> None`

#### Метод `_split(self, d: int, nxt: int, st: _State, work: list) -> None`

В прерывании переменная из SRAM неизвестна; если в ней бывает всего два-три значения (tone_pins: номер пина или 255), разбирается каждое по отдельности.

#### Метод `_indirect(self, st: _State) -> List[int]`

Цели icall/ijmp: точный Z или функции, чьи адреса программа кладёт в SRAM.

#### Метод `_enter_cases(self, targets: List[int], st: _State, work: list) -> int`

#### Метод `_is_function_start(self, address: int) -> bool`

#### Метод `_skip(self, pc: int, st: _State, condition: Optional[bool], work: list) -> int`

#### Метод `_execute(self, insn: Instruction, pc: int, st: _State, work: list) -> Optional[int]`

#### Метод `_indexed(self, operand: str, value: Optional[Value], pc: int, st: _State, data_copy: bool=False) -> Value`

ld/st по X, Y, Z с пост-инкрементом, пре-декрементом или смещением.

#### Метод `_arithmetic(self, m: str, ops: tuple, d: int, pc: int, st: _State) -> None`

#### Метод `_bitwise(self, m: str, ops: tuple, d: int, pc: int, st: _State) -> None`

## `core.analysis.pin_usage`

> Модуль:
> Какими пинами прошивка AVR управляет и какие читает (статический анализ, без AI).
>
> Обращения к пинам находит ``pin_explorer``; здесь они превращаются в список
> пинов с местами в коде и в комментарий для начала C++. Пин, номер которого
> известен только во время работы, попадает в «не определено».

Константы модуля: `PIN_BLOCK_BEGIN = '// ==== Пины прошивки: статический анализ машинного кода, без AI ===='`, `PIN_BLOCK_END = '// ==== конец списка пинов ===='`, `_SUPPORTED = {'atmega1280', 'atmega168p', 'atmega2560', 'atmega328p', 'atmega328pb', 'atme…`

### Класс `PinSite`

#### Метод `text(self) -> str`

### Класс `PinInfo`

#### Метод `register_name(self) -> str`

### Класс `PinReport`

#### Метод `pin(self, name: str) -> Optional[PinInfo]`

Пин по первой части имени: "D13", "A0", "PB6".

### Класс `_Report`

#### Метод `__init__(self, explorer: Explorer, program: IRProgram, hw, board_id: str)`

#### Метод `name_of(self, entry: int, root: int) -> str`

#### Метод `site(self, raw: tuple) -> PinSite`

#### Метод `pin(self, port: str, bit: int) -> PinInfo`

#### Метод `add(self, port: str, bit: int, action: str, events: dict) -> None`

#### Метод `build(self) -> PinReport`

#### Метод `_gpio(self, events: dict) -> None`

#### Метод `_peripherals(self, events: dict, chip) -> None`

#### Метод `_classify(self) -> None`

#### Метод `_unresolved(self, events: dict) -> None`

### Функция `analyze_pins(program: IRProgram, raw_asm: str, board_id: str='', should_stop: Optional[Callable[[], bool]]=None) -> PinReport`

Находит пины по IR-программе (точки входа) и полному тексту ASM.

### Функция `build_pin_block(raw_asm: str, *, mcu_type: str, f_cpu: int, board_id: str='', function_names: Optional[Dict[int, str]]=None, should_stop: Optional[Callable[[], bool]]=None) -> Tuple[str, PinReport]`

Комментарий со списком пинов прямо из текста ASM; ValueError, если ASM не разобрать.

### Функция `render_pin_block(report: PinReport) -> str`

Комментарий для начала C++-файла.

### Функция `_comment(lines: List[str]) -> str`

### Функция `pin_block_span(code: str) -> Optional[Tuple[int, int]]`

Где в C++ стоит список пинов (вместе с пустой строкой после него).

### Функция `insert_pin_block(code: str, block: str) -> str`

Ставит список пинов в начало C++ или заменяет уже имеющийся.

## `core.analysis.pseudo_c`

> Модуль:
> План v2: псевдо-C представление для ЧТЕНИЯ прошивки.
>
> База — эвристический трек (те же тела, но с именами объектов ``ticks`` /
> ``table`` и свёрнутым кадром ISR), а не сырой вывод лифтера. Поверх тел —
> проходы читаемости: инлайн одноразовых темпов лифтера, переименование
> переменных (``v_0x00E4_r24`` → ``t0``, phi-переменные → ``i``/``j``),
> вырезание регистровой «флаговой бухгалтерии» транслитераций с
> подстановкой выражений в условия переходов, сворачивание обратных
> ``goto``-циклов в ``do { ... } while (...);``, ISR — обёртками
> ``ISR(...)``. Это представление для понимания, не продукт сборки:
> статусы тел сохранены (✓ strict_lift · ⚠ транслитерация · ? нет тела).

Константы модуля: `PSEUDO_MARKER = '// PSEUDO-C: для чтения, НЕ собирать и НЕ прошивать'`, `_TEMP_VARS = ('_t', '_c', '_w')`, `_FLAG_VARS = ('_C', '_Z', '_N', '_V', '_S', '_H', '_T', '_I')`

### Функция `_status_map(lift_result: Any, heuristic: Any) -> dict[int, str]`

### Функция `_brace_body(section: str) -> tuple[str, list[str]]`

(сигнатура, строки тела без внешних скобок) из текста секции heuristic.

### Функция `_subst_word(line: str, var: str, expr: str) -> str`

### Функция `_regs_in(expr: str) -> set[str]`

### Функция `_clean_translit(lines: list[str]) -> list[str]`

Общая чистка транслитерации (arduino_semantic) + сброс decl темпов.

### Функция `_inline_single_use(lines: list[str]) -> list[str]`

Инлайн присваиваний темпам v_*, используемым ровно один раз после записи.

### Функция `_rename_vars(lines: list[str], sig: str) -> tuple[str, list[str]]`

Переименовать параметры in_rN и темпы лифтера в читаемые имена.

### Функция `_drop_unreferenced_labels(lines: list[str]) -> list[str]`

### Функция `_fold_backward_loops(lines: list[str]) -> list[str]`

`L: ... if (c) goto L;` -> `L: do { ... } while (c);` (простые случаи).

### Функция `_cleanup_body(lines: list[str], *, translit: bool, sig: str='', rename: bool=True) -> tuple[str, list[str]]`

### Функция `_display_name(program: Any, entry: int) -> str`

### Функция `build_pseudo_c(program: Any, lift_result: Any=None, heuristic: Any=None) -> str`

Читаемое псевдо-C по heuristic-телам (+ статусы строгого лифтера).

## `core.analysis.readable_cpp`

> Модуль:
> Презентационный слой читаемости для C++-выходов генераторов.
>
> Движки (`ir_native_cpp`, `arduino_semantic`, `heuristic_cpp`, DREAD/SMT)
> не меняются: строгий лифтер по-прежнему эмитит SSA-версии
> (`v_0x0104_r24`, join-переменные, версию флага C), транслитерация —
> регистрово-флаговую бухгалтерию (`rN`, `_t`, `_C`, `_Z`...). Этот модуль
> превращает уже сгенерированный код в читаемый на границах вывода
> (файлы strict/heuristic/merged, C-скелет, скетч):
>
> - SSA-версии одного регистра сворачиваются в одну локальную переменную
>   (join-копии становятся самосприсваиваниями и отбрасываются; порядок
>   присваиваний в тексте тот же, поэтому значение переменной в точке
>   чтения равно версии, которую читал исходный лифтер);
> - транслитерация проходит ту же чистку, что псевдо-C (env-подстановка
>   темпов/флагов), но с восстановлением объявлений выживших темпов —
>   выход остаётся компилируемым;
> - недостижимый код после безусловных `return`/`goto` (до следующей
>   помеченной goto-цели) вырезается;
> - флаговые темпы переименовываются в слова (`_C` → `carry`, `_t` → `tmp`);
> - тело переиндентируется по глубине скобок, комментарии «только флаги»
>   и пустые строки убираются.
>
> Преобразования чисто текстовые и консервативные; функция идемпотентна
> на уже читаемом коде (повторный проход не меняет текст), что нужно
> конвейеру, где один и тот же код проходит слой дважды (merged → скетч).

Константы модуля: `_FLAG_RENAMES = {'_C': 'carry', '_H': 'flag_h', '_I': 'flag_i', '_N': 'flag_n', '_S': 'flag_s…`, `_TEMP_TYPES = {'carry': 'uint8_t', 'flag_h': 'uint8_t', 'flag_i': 'uint8_t', 'flag_n': 'uin…`

### Функция `_brace_delta(line: str, in_block: bool) -> tuple[int, bool]`

Чистый вклад скобок строки (пропуск комментариев и литералов).

### Функция `_brace_end(code: str, open_idx: int) -> int`

Индекс закрывающей ``}`` для ``{`` в open_idx (как в sketch_ready).

### Функция `is_translit_body(lines: list[str]) -> bool`

Тело транслитерации (rN-объявления / флаговые темпы), а не strict-лифта.

### Функция `_has_versions(lines: list[str], sig: str) -> bool`

### Функция `_coalesce_ssa(lines: list[str], sig: str) -> tuple[str, list[str]]`

Все версии регистра (v_/j_/in_) → одно каноническое имя на регистр.

### Функция `_is_side_effecting(ln: str) -> bool`

Строка с наблюдаемым эффектом (вызов, запись не в локальный темп).

### Функция `_drop_unreachable(lines: list[str]) -> list[str]`

Вырезать локально мёртвые строки между безусловным return/goto и следующей меткой / побочно-эффектной строкой.

### Функция `_fold_self_ops(lines: list[str]) -> list[str]`

`x = (uint8_t)(x ^ x)` → `x = 0;`, `x = (x & x)` → убрать (clr/само-ops).

### Функция `_rename_flag_temps(sig: str, lines: list[str]) -> tuple[str, list[str]]`

### Функция `_ensure_temp_decls(lines: list[str], sig: str) -> list[str]`

Объявления темпов (carry/tmp/...), на которые ссылается тело, но чьё объявление снесла чистка (drop_temp_decls).

### Функция `_ensure_zero_init(lines: list[str]) -> list[str]`

Голые объявления темпов → `= 0` (семантика лифтера/транслитерации: все их объявления были с нулевой инициализацией).

### Функция `_reindent(lines: list[str]) -> list[str]`

Переиндент тела по глубине скобок: операторы на 4 отступ + 4*глубина, метки — на уровень охватывающего блока, case — на уровень switch+1.

### Функция `readable_body_lines(lines: list[str], sig: str='') -> tuple[str, list[str]]`

Читаемое тело одной функции: (новая сигнатура, строки тела без скобок).

### Функция `readable_section(text: str) -> str`

Читаемая версия одной секции-функции heuristic/merged-трека.

### Функция `_rename_proto_params_line(ln: str) -> str`

in_rN → arg/arg_hi/arg_rN в строке прототипа (как _rename_proto_params).

### Функция `readable_cpp_code(code: str) -> str`

Читаемая версия целого C++-файла (strict/heuristic/merged/скетч).

### Функция `_sync_prototypes_and_calls(text: str) -> str`

Параметры прототипов = параметрам определений; вызовы void-функций без аргументов.

### Функция `_ensure_includes(text: str) -> str`

pgm_read_byte без pgmspace.h и SFR-имена без avr/io.h — добавить include.

## `core.analysis.rizin_importer`

> Модуль:
> Импорт результатов анализа Rizin / `rz-ghidra` (`aflj`, `afvj`, `axj`, `pdg`)
> в `AnalysisDB` (Stage 6D, без Qt, работает с любым словарём вывода Rizin).
>
> Все изменения записываются одной транзакцией в слой `"imported"` (по умолчанию),
> поэтому никогда не затирают ручные правки `"user"` и откатываются одним `Undo`.

Константы модуля: `_RZ_NAME_PREFIXES = ('sym.imp.', 'sym.', 'dbg.', 'reloc.', 'fcn.', 'loc.')`, `_XREF_KIND_MAP = {'CALL': 'call', 'CJMP': 'jump', 'CODE': 'jump', 'DATA': 'data', 'JMP': 'jump…`

### Класс `RizinImportReport`

Сводка импорта данных Rizin (`aflj`/`afvj`/`axj`/`pdg`) в `AnalysisDB`.

#### Метод `format_summary(self) -> str`

### Функция `_clean_rz_func_name(raw_name: str) -> Tuple[Optional[str], bool]`

Возвращает `(clean_ident, is_meaningful)`. Имена вида `fcn.00000100` считаются автогенерированными (`is_meaningful=False`).

### Функция `_clean_rz_signature(sig: str) -> str`

### Функция `_iter_afvj_vars(raw_vars: Any) -> List[Tuple[str, str, str, str]]`

Приводит вывод `afvj` (как Rizin 0.5–0.9 `list[dict]`, так и Rizin/r2 `dict[str, list]`) к списку `(name, var_type, storage_key, role)`.

### Функция `apply_rizin_analysis(db: AnalysisDB, analysis_result: Dict[str, Any], *, layer: AnnotationLayer='imported', source_name: str='rizin', replace_layer: bool=False, merge_xrefs: bool=True) -> RizinImportReport`

Применяет словарь `RizinBackend.analyze_firmware(...)` к `AnalysisDB` одной транзакцией в указанный слой (`"imported"` по умолчанию).

### Функция `build_decompiled_bundle(analysis_result: Dict[str, Any], db: Optional[AnalysisDB]=None) -> str`

Объединяет все `pdg`-фрагменты из `analyze_firmware` в один C-текст.

## `core.analysis.signature_corpus`

> Модуль:
> Каталог учебных скетчей для автоматического наращивания базы сигнатур.
>
> Идея корпусного метода: по одному скетчу на штатную функцию Arduino/avr-libc,
> компиляция каждого для целевой платы, извлечение правил из готового ELF
> (`signature_extractor.extract_from_elf`) и слияние в пользовательскую базу.
> Шаблон намеренно делает вызов неустранимым для оптимизатора: аргументы —
> `volatile` переменные, результат — в `volatile` приёмник, поэтому функция
> остаётся в ELF, даже если результат скетчу не нужен.
>
> Чего корпус не даст (честно, ожидается планом):
> - макросы и `static inline` из заголовков (`min`/`max`/`constrain`,
>   `interrupts()`/`noInterrupts()`, `wdt_disable()`, `lowByte` и т.п.) —
>   отдельной функции в ELF нет, учить нечего; такие записи помечены
>   `expect_symbol=False`, генератор всё равно создаёт скетч, а отчёт честно
>   покажет отсутствие символа;
> - функции, которые компилятор инлайнит в точку вызова в данном TU, —
>   попадут в отчёт как отсутствующие цели, а не как молчаливый успех.
>
> Каждая запись может отсутствовать целиком и пополняться внешним JSON
> (`load_catalog_file`): поля `id`, `title`, `body`, `includes`, `globals`,
> `targets`, `expect_symbol` — так добавляются функции популярных библиотек
> без правок кода.
>
> Модуль Qt-независимый и не запускает процессы: генерация скетчей — чистая
> запись файлов, компиляция — забота `tools/build_signature_corpus.py`.

Константы модуля: `_SINK_GLOBALS = 'volatile uint8_t corpus_pin = 13;\nvolatile uint8_t corpus_pin2 = 12;\nvolat…`

### Класс `CorpusEntry`

Один учебный скетч корпуса.

#### Метод `validate(self) -> None`

### Функция `_entry(entry_id: str, title: str, body: str, **kw: Any) -> CorpusEntry`

### Функция `render_sketch(entry: CorpusEntry) -> str`

Текст `.ino` для одной записи корпуса.

### Функция `generate_corpus(output_dir: str | Path, entries: Sequence[CorpusEntry]=ARDUINO_AVR_CORPUS) -> Dict[str, Any]`

Создать каталоги скетчей `<id>/<id>.ino` и `manifest.json`; вернуть манифест.

### Функция `load_catalog_file(path: str | Path) -> Tuple[CorpusEntry, ...]`

Внешний каталог корпуса из JSON (список объектов или {"entries": [...]}).

## `core.analysis.signature_extractor`

> Модуль:
> Автоматическое извлечение сигнатур функций из сборок с символами
> (ELF `.elf` со `.symtab`, либо текущая прошивка с уже известными именами функций).
>
> Смысл: сигнатура можно выучить только там, где имя функции уже известно.
> Голая прошивка `.hex`/`.bin` имен не содержит — из неё имена не извлечь.
> Поэтому источники истины для обучения:
>
> 1. Собственные сборки: `.ino` собирается arduino-cli (см. `ArduinoCliCompiler`),
>    готовый `.elf` в выходном каталоге содержит таблицу символов. Имена функций
>    берутся из `.symtab` (`symbol_importer.parse_elf_symbols`), инструкции —
>    дизассемблированием исполняемых секций.
> 2. Текущая загруженная прошивка, по именам которой уже применён импорт символов
>    (`imported`), ручная разметка (`user`) или оригинал дизассемблера:
>    `rules_from_ir_program` по IR-программе и карте адрес -> имя.
>
> Извлечённое правило обобщает инструкцию так, чтобы оно переживало
> перелинковку другой прошивки того же тулчейна:
>
> - операнды переходов/вызовов (`call/jmp/rcall/rjmp/br*/icall/...`) -> `*`;
> - абсолютный адрес в `lds/sts` -> `<addr>`;
> - регистры и непосредственные операнды арифметики сохраняются как есть
>   (это семантика библиотечной функции; другой `-O`/тулчейн = другое правило,
>   при слиянии варианты одного имени сосуществуют).
>
> Правила копятся в пользовательской базе `signatures_custom.json` рядом с
> настройками приложения (`config/` в папке приложения, см. `config_manager`),
> слияние с существующим файлом — без дублей, атомарной заменой. GUI при этом
> подмешивает файл к встроенным правилам автоматически при старте.
>
> Модуль Qt-независимый, `shell=True` нигде нет; дизассемблирование ELF
> выполняет вызывающий код через переданный `disassembler` (GUI-воркер на
> avr-objdump) либо локальный capstone, если он установлен.

Константы модуля: `CUSTOM_SIGNATURES_FILENAME = 'signatures_custom.json'`, `DEFAULT_EXTRACT_PRIORITY = 30`, `DEFAULT_MAX_PATTERN_INSNS = 14`, `MIN_PATTERN_INSNS = 3`, `_MAX_ELF_SECTIONS = 4096`, `_ELF_MAGIC = b'\x7fELF'`, `_SHT_PROGBITS = 1`, `_SHF_EXECINSTR = 4`

### Функция `_is_control(mnemonic: str) -> bool`

### Класс `ExtractionReport`

Итог извлечения: построенные правила и пропущенные имена с причинами.

#### Метод `to_dict(self) -> Dict[str, Any]`

### Класс `MergeReport`

#### Метод `to_dict(self) -> Dict[str, Any]`

### Функция `get_custom_signature_db_path() -> Path`

Файл пользовательской базы сигнатур в каталоге настроек приложения.

### Класс `_Insn`

### Функция `_coerce_insn(item: Any) -> Optional[_Insn]`

### Функция `_coerce_insns(insns: Sequence[Any]) -> List[_Insn]`

### Функция `_generalize_operand(mnemonic: str, operand: str) -> str`

### Функция `generalize_mnemonic_seq(insns: Sequence[Any], *, max_pattern_insns: int=DEFAULT_MAX_PATTERN_INSNS) -> Tuple[str, ...]`

Шаблонная последовательность инструкций: адреса переходов обобщены.

### Функция `_build_pattern_hex(coerced: Sequence[_Insn], *, max_bytes_insns: int=8) -> str`

Байтовый префикс функции; инструкции переходов маскируются целиком.

### Функция `rule_from_instructions(name: str, insns: Sequence[Any], *, source: str='', arch: str='avr', priority: int=DEFAULT_EXTRACT_PRIORITY, max_pattern_insns: int=DEFAULT_MAX_PATTERN_INSNS) -> Optional[FunctionSignatureRule]`

Одно правило из инструкций функции или None, если учить нечего.

### Функция `_parse_length_prefixed(s: str, pos: int) -> Tuple[Optional[str], int]`

### Функция `_skip_template_args(s: str, pos: int) -> int`

Пропуск `I...E` (аргументы шаблона) с учётом вложенности; -1 при обрыве.

### Функция `demangle_simple(name: str) -> Optional[str]`

Минимальный деманглер Itanium для учебных сигнатур Arduino/C++.

### Функция `_skip_reason(name: str, skip_names: frozenset) -> Optional[str]`

### Функция `rules_from_named_instructions(named_insns: Mapping[str, Sequence[Any]], *, source: str='', arch: str='avr', skip_names: frozenset=DEFAULT_SKIP_NAMES, priority: int=DEFAULT_EXTRACT_PRIORITY, max_pattern_insns: int=DEFAULT_MAX_PATTERN_INSNS) -> ExtractionReport`

Правила по карте «имя функции -> её инструкции» с отчётом о пропущенных.

### Функция `rules_from_ir_program(program: Any, names_by_addr: Mapping[int, str], *, source: str='', arch: str='avr', **kwargs: Any) -> ExtractionReport`

Правила по IR-программе и известным именам функций (адрес -> имя).

### Функция `rule_to_dict(rule: FunctionSignatureRule) -> Dict[str, Any]`

Правило -> JSON-объект в формате `SignatureDatabase.from_json_file`.

### Функция `_rule_from_dict(item: Any) -> FunctionSignatureRule`

### Функция `_rule_key(rule: FunctionSignatureRule) -> Tuple[str, str, str, Tuple[str, ...]]`

### Функция `merge_rules_into_file(path: str | Path, rules: Sequence[FunctionSignatureRule]) -> MergeReport`

Слить правила в JSON-базу пользователя: без дублей, атомарно.

### Класс `ElfCodeSection`

### Функция `_read_cstr(buf: bytes, offset: int) -> str`

### Функция `elf_code_sections(data: bytes) -> List[ElfCodeSection]`

Исполняемые секции ELF32/ELF64 (LE/BE) с их байтами.

### Функция `_capstone_named_instructions(sections: Sequence[ElfCodeSection], symbols: Sequence[Any], mcu_type: str) -> Dict[str, List[Dict[str, Any]]]`

Инструкции по символам через capstone (если установлен).

### Функция `extract_from_elf(path: str | Path, *, mcu_type: str='atmega328p', f_cpu: int=16000000, arch: str='avr', disassembler: Optional[Callable[[Sequence[ElfCodeSection], str], str]]=None, source: Optional[str]=None) -> ExtractionReport`

Сигнатуры из ELF с `.symtab`: имена — из символов, код — дизассемблированием.

## `core.analysis.signatures`

> Модуль:
> Распознавание стандартных функций `avr-libc`, `libgcc` и Arduino Core
> по сигнатурам (Stage 6C, без Qt).
>
> Поддерживает два взаимодополняющих механизма:
> 1. Маскированные байтовые сигнатуры (`pattern_hex`, например `"90 e0 9b bd ?? ??"`) —
>    проверяются по сырым байтам функции из `BinaryInspector` (или `.byte`).
> 2. Мнемонические сигнатуры (`mnemonic_seq`, список кортежей
>    `(mnemonic, *operand_patterns)` с wildcard `"*"`) — работают даже без
>    бинарного образа, прямо по разобранному ASM-листингу.
>
> Также поддерживается загрузка пользовательских JSON-файлов сигнатур.
> Результаты записываются проходом `SignatureMatchPass` строго в слой `"auto"`.

Константы модуля: `_DEFAULT_DB = None`

### Класс `FunctionSignatureRule`

Описание одной сигнатуры стандартной библиотечной функции.

### Класс `SignatureMatch`

Результат совпадения функции с библиотечной сигнатурой.

### Функция `_parse_hex_pattern(pattern_hex: str) -> List[Optional[int]]`

### Функция `_match_bytes(data: bytes, compiled: Sequence[Optional[int]]) -> bool`

### Функция `_norm_insn_tokens(ins: Any) -> Tuple[str, Tuple[str, ...]]`

### Функция `_parse_pat_line(pat: str) -> Tuple[str, Tuple[str, ...]]`

### Функция `_op_matches(actual: str, expected: str) -> bool`

### Функция `_is_num_tok(tok: str) -> bool`

### Функция `_insn_matches(actual: Tuple[str, Tuple[str, ...]], pat: str) -> bool`

### Функция `_match_mnemonic_seq(insns_tok: Sequence[Tuple[str, Tuple[str, ...]]], seq: Sequence[str], *, anchor_start: bool=False) -> bool`

### Класс `SignatureDatabase`

База маскированных байтовых и мнемонических сигнатур функций.

#### Метод `__init__(self, rules: Optional[Sequence[FunctionSignatureRule]]=None)`

#### Метод `_sort_rules(self) -> None`

#### Метод `add_rule(self, rule: FunctionSignatureRule) -> None`

#### Метод `from_json_file(cls, path: str | Path, *, include_builtin: bool=True) -> 'SignatureDatabase'`

#### Метод `match_function(self, func_addr: str, insns: Sequence[Any], *, arch: str='avr', raw_bytes: Optional[bytes]=None) -> Optional[SignatureMatch]`

Возвращает наилучшее совпадение для функции или None.

### Функция `get_default_signature_db() -> SignatureDatabase`

### Функция `matches_for_ir_program(db: SignatureDatabase, program: Any) -> List[SignatureMatch]`

Совпадения сигнатур по функциям IR-программы (evidence-конвейер).

### Функция `_taken_function_names(ctx: Any) -> Dict[str, set]`

Имена функций, уже занятые оригиналом, слоями user/imported/ai и текущим проходом.

### Функция `run_signature_pass(ctx: Any, sig_db: Optional[SignatureDatabase]=None) -> int`

Проход сопоставления всех функций из `AnalysisContext` с базой сигнатур.

## `core.analysis.static_analyzer`

> Модуль:
> Конвейер детерминированного статического анализа прошивок (без AI, Stage 6A).
>
> Архитектура:
> - Независимые проходы (`AnalysisPass`), работающие с общим `AnalysisContext`.
> - Все результаты записываются **одной транзакцией** в слой `"auto"` `AnalysisDB`
>   (`user > imported > ai > auto`), поэтому ручные правки и результаты ИИ не
>   перезаписываются, а весь запуск откатывается одним `undo()`.
> - Исходный `firmware.asm` на диске никогда не изменяется (bit-exact round-trip сохранён).
> - На Stage 6A реализованы:
>   1. `HardwareSfrPass` — расшифровка AVR SFR/MMIO, битов и пинов Arduino.
>   2. `XrefsAndSymbolsPass` — Xrefs (`call`/`jump`/`read`/`write`), SRAM-переменные,
>      16-битные пары и флаг `volatile` при доступе из `ISR_*`.
>   3. `IdiomsAndStringsPass` — критические секции, `cli`/`sei`/`wdr`/`sleep`/`reti`,
>      `lpm`/`__zero_reg__`, прологи/эпилоги и привязка строк из `BinaryInspector`.
>   4. `FunctionsAndFindingsPass` — CRT-паттерны, оценка baudrate UART из `UBRR` и
>      `F_CPU`, оценка задержек `sbiw+brne`, именование `sub_*` по периферии,
>      сводки функций с Xrefs и базовый аудит (гонки ISR, `sei` в ISR, WDT).

Константы модуля: `_STD_BAUDS = (300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 38400, 57600, 74880, …`

### Класс `AnalysisCancelled(RuntimeError)`

Исключение при штатной отмене фонового автоанализа пользователем.

### Функция `_parse_int(token: str) -> Optional[int]`

### Функция `_reg_num(token: str) -> Optional[int]`

### Функция `_is_branch(mnem: str) -> bool`

### Класс `ParsedInsn`

### Класс `SramAccessStats`

#### Метод `is_isr_shared(self) -> bool`

### Класс `StaticAnalysisReport`

#### Метод `format_summary(self) -> str`

#### Метод `to_dict(self) -> Dict[str, Any]`

### Класс `_PendingComment`

### Класс `AnalysisContext`

Общее рабочее состояние, передаваемое между проходами конвейера.

#### Метод `__init__(self, raw_asm: str, db: AnalysisDB, *, mcu_type: str, architecture: str, f_cpu: int, hw_defs: HardwareDefs, inspector: Optional[BinaryInspector]=None, device_desc: Optional[Any]=None, signature_db: Optional[Any]=None, cancel_check: Optional[Callable[[], bool]]=None, progress_cb: Optional[Callable[[str], None]]=None)`

#### Метод `check_cancelled(self) -> None`

#### Метод `emit_progress(self, msg: str) -> None`

#### Метод `add_comment(self, addr_hex: str, text: str, *, kind: CommentKind='eol', verbosity: CommentVerbosity='compact') -> None`

#### Метод `add_xref(self, target_addr_hex: str, from_addr_hex: str, kind: str, from_func: str) -> None`

#### Метод `get_sram(self, addr: int) -> SramAccessStats`

### Функция `_parse_asm_into_context(ctx: AnalysisContext) -> None`

Линейно парсит GNU ASM с пропуском пустых 0xFF-блоков.

### Класс `AnalysisPass`

#### Метод `run(self, ctx: AnalysisContext) -> None`

### Класс `HardwareSfrPass(AnalysisPass)`

Проход 1: расшифровка обращений к регистрам SFR/MMIO, битам и пинам Arduino.

#### Метод `run(self, ctx: AnalysisContext) -> None`

### Класс `XrefsAndSymbolsPass(AnalysisPass)`

Проход 2: перекрёстные ссылки (call/jump/read/write) и автоименование SRAM-переменных.

#### Метод `run(self, ctx: AnalysisContext) -> None`

### Класс `IdiomsAndStringsPass(AnalysisPass)`

Проход 3: AVR-идиомы (критические секции, прерывания, стек) и ссылки на строки.

#### Метод `run(self, ctx: AnalysisContext) -> None`

### Функция `_nearest_std_baud(baud: float) -> Optional[int]`

### Класс `FunctionsAndFindingsPass(AnalysisPass)`

Проход 4: CRT, оценка UART/задержек, именование функций, сводки и поиск багов.

#### Метод `run(self, ctx: AnalysisContext) -> None`

#### Метод `_detect_uart_baud(self, ctx: AnalysisContext, insns: List[ParsedInsn]) -> Optional[Tuple[int, int]]`

#### Метод `_detect_sbiw_delay(self, ctx: AnalysisContext, insns: List[ParsedInsn]) -> Optional[float]`

#### Метод `_suggest_function_name(self, ctx: AnalysisContext, fn_addr: str, insns: List[ParsedInsn], detected_baud: Optional[Tuple[int, int]], detected_delay_ms: Optional[float]) -> Optional[Tuple[str, str]]`

### Класс `SignatureMatchPass(AnalysisPass)`

Проход 6: сопоставление функций со встроенными и пользовательскими сигнатурами.

#### Метод `run(self, ctx: AnalysisContext) -> None`

### Функция `_annotate_svd_mmio(ctx: AnalysisContext) -> None`

Аннотирует обращения к 32-битным MMIO-регистрам по загруженному SVD (ARM/RISC-V).

### Функция `default_passes() -> List[AnalysisPass]`

### Класс `StaticAnalysisPipeline`

Оркестратор проходов статического анализа. Всегда запускается явно по команде.

#### Метод `__init__(self, passes: Optional[Iterable[AnalysisPass]]=None)`

#### Метод `run(self, raw_asm: str, db: AnalysisDB, *, mcu_type: Optional[str]=None, board_id: Optional[str]=None, f_cpu: Optional[int]=None, toolchain_bin_dir: Optional[str]=None, inspector: Optional[BinaryInspector]=None, device_desc: Optional[Any]=None, signature_db: Optional[Any]=None, clear_previous_auto: bool=True, cancel_check: Optional[Callable[[], bool]]=None, progress_cb: Optional[Callable[[str], None]]=None) -> StaticAnalysisReport`

#### Метод `_commit(self, ctx: AnalysisContext, report: StaticAnalysisReport, *, clear_previous_auto: bool) -> None`

### Функция `_format_func_prototype(ctx: AnalysisContext, db: AnalysisDB, faddr: str) -> str`

Форматирует C-прототип функции с её финальным именем после переименования.

## `core.analysis.symbol_importer`

> Модуль:
> Импорт символов из `.elf`, `.map` (GNU ld) и `.sym` (`nm` / IDA / простой формат)
> в слой `"imported"` базы `AnalysisDB` (Stage 6C, без Qt).
>
> Чистый Python (без `pyelftools` и внешних утилит):
> - ELF32 / ELF64, little-endian и big-endian, разбор `.symtab` / `.dynsym` / `.strtab`.
> - Автоматический маппинг адресных пространств AVR в ELF/MAP:
>   - Flash: `0x00000000..0x007FFFFF`
>   - SRAM:  `0x00800000..0x0080FFFF` -> `addr & 0xFFFF`
>   - EEPROM:`0x00810000..0x0081FFFF` -> `addr & 0xFFFF` (секция `.eeprom`)
> - Защита от огромных и повреждённых файлов (лимит 64 МБ, проверки границ смещений).

Константы модуля: `MAX_ELF_SECTIONS = 4096`, `MAX_ELF_SYMBOLS = 200000`, `_ELF_MAGIC = b'\x7fELF'`, `_SHT_SYMTAB = 2`, `_SHT_STRTAB = 3`, `_SHT_DYNSYM = 11`, `_SHN_UNDEF = 0`, `_SHN_ABS = 65521`, `_SHN_COMMON = 65522`, `_SHN_LORESERVE = 65280`, `_STT_NOTYPE = 0`, `_STT_OBJECT = 1`, `_STT_FUNC = 2`, `_STT_SECTION = 3`, `_STT_FILE = 4`, `_STB_LOCAL = 0`, `_STB_GLOBAL = 1`, `_STB_WEAK = 2`, `_IGNORED_PREFIXES = ('.L', '$a', '$t', '$d', '$x', '__trampolines')`, `_DEBUG_SECTIONS = ('.debug', '.comment', '.note', '.stab', '.shstrtab', '.strtab', '.symtab', '…`

### Класс `ImportedSymbol`

Один символ, извлечённый из `.elf`, `.map` или `.sym`.

### Класс `SymbolImportReport`

Сводка применения импортированных символов к `AnalysisDB`.

#### Метод `format_summary(self) -> str`

### Функция `_check_size(path: Path) -> int`

### Функция `detect_symbol_format(path: str | Path) -> str`

Определяет формат файла символов: `'elf'`, `'map'` или `'sym'`.

### Функция `_map_address_space(addr: int, section: str, *, is_avr: bool) -> Tuple[int, str]`

### Функция `_read_cstr(buf: bytes, offset: int) -> str`

### Функция `parse_elf_symbols(data: bytes, *, is_avr: bool=False) -> List[ImportedSymbol]`

Разбирает `.symtab` и `.dynsym` из байтов ELF32/ELF64 (LE/BE).

### Функция `parse_map_symbols(text: str, *, is_avr: bool=False) -> List[ImportedSymbol]`

Разбирает символы из GNU `ld` `.map` файла.

### Функция `parse_sym_symbols(text: str, *, is_avr: bool=False) -> List[ImportedSymbol]`

Разбирает `.sym` / `nm` (`addr [size] type name`) и `addr [= ] name`.

### Функция `import_symbols_file(path: str | Path, *, mcu_type: str='atmega328p', fmt: str='auto') -> Tuple[str, List[ImportedSymbol]]`

Читает `.elf`, `.map` или `.sym` и возвращает `(format_used, symbols)`.

### Функция `sanitize_symbol_name(raw_name: str, fallback_prefix: str='sym') -> Optional[str]`

### Функция `_guess_var_type(sym: ImportedSymbol) -> str`

### Функция `apply_imported_symbols(db: AnalysisDB, symbols: Sequence[ImportedSymbol], *, source_name: str='import', fmt: str='sym', replace_imported: bool=False) -> SymbolImportReport`

Применяет импортированные символы к `AnalysisDB` в слой `'imported'` одной транзакцией.

## `core.analysis.user_code`

> Модуль:
> Классификация функций прошивки: пользовательский скетч vs ядро/библиотеки.
>
> Компилятор Arduino встраивает в прошивку всё ядро (init, HardwareSerial,
> Print, Stream, WString, wiring), библиотеки и загрузчик: лифтинг «всего
> подряд» даёт 19 тысяч строк ради 151-строчного исходного скетча. Этот
> модуль разделяет функции по происхождению эвристиками поверх IR:
>
> - граф вызовов (прямые рёбра и замыкание с косвенными целями);
> - точка входа: reset -> main() ядра -> init(); setup(); for(;;) loop();
>   (монолитный main без Arduino-паттерна считается пользовательским);
> - «кластер объекта скетча»: непрерывный интервал функций вокруг
>   setup/loop до ближайшего якоря (сильная сигнатура / icall / vtable),
>   с лимитом длины расширения (в сборке Arduino объект скетча
>   (.ino.cpp.o) линкуется одним блоком перед библиотеками и ядром;
>   достижимость из setup/loop сама по себе не даёт «пользовательскости» —
>   иначе тела библиотек снова заполнят скетч);
> - сильные сигнатуры ядра по регистрам периферии (UART/TWI/SPI/EEPROM/ADC),
>   flash-таблицам портов (port_to_mode/output/input_PGM — uint16-адреса
>   DDR/PORT/PIN), паттернам millis/micros, ISR TIMER0_OVF;
> - достижимость: недостижимые из reset и не являющиеся обработчиками
>   векторов функции (загрузчик, мёртвый код) исключаются целиком.
>
> Тела функций ядра/библиотек в читаемые треки не попадают: вместо тел —
> внешние объявления и, где сигнатура распознана уверенно, настоящие имена
> Arduino API (pinMode, Serial.write, millis...), которыми Arduino IDE
> подключит ядро при сборке. Классификация — эвристика: пограничные случаи
> (свои драйверы на регистрах UART/SPI внутри скетча) честно видны в
> code_map и могут быть поправлены флагом --full-code (полный вывод).

Константы модуля: `_STRONG_GROUPS = {'adc', 'eeprom', 'i2c', 'spi'}`, `_CALL_MNEMS = {'call', 'eicall', 'icall', 'rcall'}`, `_SERIAL_NAMES = {0: 'Serial', 1: 'Serial1', 2: 'Serial2', 3: 'Serial3'}`, `_API_SIGNATURES = {'analogRead': (1, 1), 'analogReference': (0, 1), 'analogWrite': (0, 2), 'del…`, `_ABI_BYTE_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)`

### Класс `CodeClassification`

#### Метод `excluded(self) -> dict[int, str]`

#### Метод `excluded_addrs(self) -> set[int]`

#### Метод `summary(self) -> dict[str, Any]`

#### Метод `to_dict(self) -> dict[str, Any]`

### Функция `_try_int(token: Any) -> Optional[int]`

### Функция `_record(program: Any, addr: int) -> dict[str, Any]`

### Функция `_target_of(record: dict[str, Any]) -> Optional[int]`

### Функция `_call_sites(program: Any, entry: int) -> list[tuple[int, int]]`

(адрес инструкции вызова, цель) для прямых call/rcall/jmp-хвостов функции.

### Функция `_rewind_target(program: Any, entry: int) -> Optional[int]`

Цель безусловного обратного перехода внутри функции (голова цикла main).

### Функция `_api_entries_split(program: Any, functions: dict) -> tuple[set[int], set[int]]`

(сильные, слабые) точки входа Arduino API/проводки ядра.

### Функция `_api_entries(program: Any, functions: dict) -> set[int]`

Точки входа, уверенно распознанные как Arduino API/проводка ядра.

### Функция `_fallthrough_predecessor(program: Any, entry: int) -> bool`

Точка входа — фрагмент внутри чужой функции?

### Функция `_plausible_setup_loop(program: Any, functions: dict, entry: int, api_entries: set[int], *, allow_no_ret: bool=False, weak_entries: Optional[set[int]]=None) -> bool`

setup()/loop() — обычные вызываемые функции: не ядро/ISR и не хвост.

### Функция `_only_called_by(functions: dict, entry: int, cand: int) -> bool`

setup()/loop() вызывает только main() ядра.

### Функция `_detect_entries(program: Any, cls: CodeClassification) -> None`

reset/main/setup/loop по графу вызовов и рекордам (без текстов тел).

### Функция `_return_site(program: Any, site: int) -> Optional[int]`

Адрес возврата вызова (successor kind=return-site), если записан.

### Функция `_arduino_main_pattern(program: Any, cand: int, functions: dict, api_entries: Optional[set[int]]=None, weak_entries: Optional[set[int]]=None) -> Optional[tuple[int, int]]`

(setup, loop), если cand — main() ядра Arduino, иначе None.

### Функция `_bfs(roots: list[int], edges: dict[int, set[int]]) -> set[int]`

### Класс `_FnSignals`

### Функция `_defs_for(program: Any)`

### Функция `_port_register_sets(defs: Any) -> dict[str, set[int]]`

{DDR|PORT|PIN: {data-адреса регистров портов этого МК}}.

### Функция `_flash_word(flash: Any, byte_addr: int) -> Optional[int]`

### Функция `_port_table_kind(program: Any, seq: list[tuple[int, str, list[str]]], reg_sets: dict[str, set[int]]) -> Optional[str]`

Тип таблицы портов (DDR/PORT/PIN), на которую ссылается функция.

### Функция `_vtable_members(program: Any, entries: set[int]) -> set[int]`

Функции-члены vtable: в flash лежат >=4 подряд указателя на функции.

### Функция `_signals(program: Any, defs: Any, reg_sets: dict[str, set[int]]) -> dict[int, _FnSignals]`

### Функция `_group_of(reg_name: str) -> str`

### Функция `_api_name(entry: int, sig: _FnSignals, is_isr: bool, vector_name: str) -> Optional[str]`

Уверенно распознаваемое имя Arduino API по регистрам/паттерну.

### Функция `_uart_register_addrs(defs: Any) -> dict[int, set[int]]`

{idx: {data-адреса регистров UART idx}} по справочнику МК.

### Функция `_uart_ctor_index(sig: _FnSignals, uart_addrs: dict[int, set[int]]) -> Optional[int]`

Конструктор HardwareSerialN хранит адреса регистров UART в полях объекта.

### Функция `_body_inf_loop_index(lines: list[str]) -> Optional[int]`

Строка начала бесконечного цикла в тексте тела (for(;;)/while(1)/L: goto L).

### Функция `_detect_from_bodies(cls: CodeClassification, bodies: dict[int, str], functions: dict, program: Any=None) -> None`

Фолбэк определения main/setup/loop по текстам тел эвристики.

### Функция `classify_program(program: Any, bodies: Optional[dict[int, str]]=None) -> CodeClassification`

Разделить функции программы на user/core/library/unreachable.

### Функция `_split_call_args(text: str) -> list[str]`

Аргументы вызова по запятым верхнего уровня (с учётом вложенности).

### Функция `_matching_paren(code: str, open_idx: int) -> Optional[int]`

Индекс закрывающей скобки для '(' в open_idx (строки/комментарии пропускаются).

### Функция `_compose_abi_args(args: list[str], arity: int) -> Optional[str]`

Собрать аргументы C++ API из байтовых ABI-регистров (r24/r25/r22/…).

### Функция `_normalize_api_call_args(name: str, args_text: str) -> str`

### Функция `_normalize_api_calls(code: str) -> str`

Привести вызовы известных Arduino API к их настоящим сигнатурам.

### Функция `apply_api_names(code: str, names: dict[int, str]) -> str`

Переименовать вызовы fn_0x… в узнанные имена Arduino API.

### Функция `filter_lifted_code(code: str, excluded: set[int]) -> str`

Убрать из текста строгого лифта тела (и прототипы) исключённых функций.

## `core.arduino_compiler`

> Модуль:
> Офлайн-сборка Arduino-скетчей через arduino-cli.
>
> Принципы:
> - Только локальные ресурсы. Команды `core update-index`, `core install`,
>   `lib install` и любые сетевые вызовы из этого модуля **не выполняются
>   никогда** (покрыто тестом состава команды). Отсутствие ядра превращается
>   в человекочитаемую подсказку доктора, а не в сетевой вызов.
> - Внешние инструменты запускаются только списком аргументов, без shell,
>   с таймаутом и `LC_ALL=C` — как в `CppCompiler`.
> - Результат — HEX (+ELF при наличии) и манифест
>   `<hex>.arduino.build.json`; `stale_sketch_reason()` по образцу
>   `cpp_compiler.stale_build_reason` блокирует устаревший HEX для SimulIDE.

Константы модуля: `ARDUINO_BUILD_INFO_SUFFIX = '.arduino.build.json'`, `_COMPILE_TIMEOUT_SEC = 180`, `_QUERY_TIMEOUT_SEC = 30`, `PINNED_CLI_VERSION = '1.6.1'`, `PINNED_CORE = 'arduino:avr@1.8.8'`, `PINNED_CORE_ID = 'arduino:avr'`

### Функция `arduino_build_info_path(hex_path: str | Path) -> Path`

### Функция `_sha256_file(path: Path) -> str`

### Функция `sketch_source_hashes(sketch_dir: str | Path) -> dict[str, str]`

SHA-256 исходников скетча (имя файла -> SHA), отсортировано по имени.

### Функция `stale_sketch_reason(hex_path: str | Path, sketch_dir: str | Path | None=None, *, fqbn: str | None=None, original_sha256: str | None=None) -> str | None`

Reject a sketch HEX stale against edited sources, FQBN or original.

### Класс `ArduinoCliCompiler`

Сборка `.ino` офлайн через arduino-cli для FQBN из пресетов плат.

#### Метод `__init__(self, custom_arduino_cli_path: str | Path | None=None, toolchain: ToolchainPaths | None=None, *, data_dir: str | Path | None=None, user_dir: str | Path | None=None, libraries: Sequence[str | Path]=())`

#### Метод `from_config() -> 'ArduinoCliCompiler'`

#### Метод `_resolve_custom(raw: Path) -> Path | None`

#### Метод `check_tools(self) -> bool`

#### Метод `_env(self) -> dict[str, str]`

#### Метод `_run(self, cmd: list[str], timeout: int=_QUERY_TIMEOUT_SEC) -> subprocess.CompletedProcess`

#### Метод `cli_version(self) -> str | None`

#### Метод `installed_cores(self) -> dict[str, str]`

`core list` офлайн: id ядра -> версия. Никогда не обновляет индекс.

#### Метод `core_installed(self, core_id: str=PINNED_CORE_ID) -> bool`

#### Метод `build_command(self, sketch_dir: str | Path, fqbn: str, build_path: str | Path, output_dir: str | Path, libraries: Iterable[str | Path] | None=None) -> list[str]`

Точный argv компиляции. Сетевых подкоманд здесь нет по построению.

#### Метод `_stage_flat_sketch(root: Path, staging_parent: Path) -> tuple[Path | None, str | None]`

Копия плоского каталога хранения в staging_parent/<имя>/ только с нужными сборке файлами (главный .ino + native.cpp); варианты кода и прочие файлы хранения в сборку скетча не попадают.

#### Метод `validate_sketch_dir(sketch_dir: str | Path) -> str | None`

arduino-cli требует `<dir>/<dir>.ino`; проверяем до запуска тулчейна.

#### Метод `_safety_error(sketch_dir: Path) -> str | None`

#### Метод `doctor_hint(self, fqbn: str='') -> str`

Человекочитаемая подсказка вместо сырого stderr компилятора.

#### Метод `compile_sketch(self, sketch_dir: str | Path, fqbn: str, output_dir: str | Path, *, libraries: Sequence[str | Path]=(), original_sha256: str | None=None, board_id: str='', build_path: str | Path | None=None, staging_parent: str | Path | None=None, timeout: int=_COMPILE_TIMEOUT_SEC) -> dict`

Собирает скетч офлайн; результат — HEX/ELF + манифест. Fail-closed при ошибках.

#### Метод `check_syntax(self, sketch_dir: str | Path, fqbn: str, *, libraries: Sequence[str | Path]=(), timeout: int=_COMPILE_TIMEOUT_SEC, temp_root: str | Path | None=None) -> dict`

Полная офлайн-компиляция во временный каталог (`.ino` одной строкой не проверить).

#### Метод `_find_output(out_dir: Path, stem: str, suffix: str) -> Path | None`

### Функция `fqbn_for_board(board_id: str) -> str | None`

FQBN пресета платы или None, если плата не покрыта arduino-cli путём.

### Функция `board_for_mcu(mcu_type: str) -> list[str]`

board_id пресетов с этим MCU (кандидаты, не утверждение «это ваша плата»).

## `core.artifacts`

> Модуль:
> Реестр артефактов проекта: происхождение, SHA-связки и устаревание.
>
> См. docs/REFORM_PLAN.md. Раньше результат каждой кнопки жил сам
> по себе, а три генератора C++ писали в один редактор поверх друг друга.
> Теперь каждый продукт — отдельный артефакт со своим файлом, SHA-256,
> версией генератора и входными SHA. Любая правка входа делает зависимые
> артефакты и их вердикты `STALE` до повторного запуска — прежний PASS не
> переносится на новый код автоматически.
>
> Qt-независимый модуль: работает и в GUI, и в headless-конвейере.

Константы модуля: `REGISTRY_FILENAME = 'artifacts.json'`, `REGISTRY_SCHEMA = 1`, `GENERATOR_VERSION = '1'`, `VERDICT_PASS = 'PASS'`, `VERDICT_FAIL = 'FAIL'`, `VERDICT_NOT_VERIFIED = 'NOT_VERIFIED'`, `VERDICT_STALE = 'STALE'`, `VERDICT_BUILD_OK = 'BUILD_OK'`, `VERDICT_EXACT_IMAGE = 'EXACT_IMAGE'`, `VERDICT_OBSERVATIONS_MATCH = 'OBSERVATIONS_MATCH'`, `VERDICT_DIAGNOSTIC_ONLY = 'DIAGNOSTIC_ONLY'`, `KIND_ORIGINAL = 'original'`, `KIND_ASM = 'asm'`, `KIND_IR = 'ir'`, `KIND_EVIDENCE = 'evidence'`, `KIND_CPP_IO = 'cpp_io'`, `KIND_CPP_EXACT = 'cpp_exact'`, `KIND_CPP_NATIVE = 'cpp_native'`, `KIND_CPP_STRICT = 'cpp_strict'`, `KIND_CPP_HEURISTIC = 'cpp_heuristic'`, `KIND_PSEUDO_C = 'pseudo_c'`, `KIND_C_SKELETON = 'c_skeleton'`, `KIND_MERGED_CPP = 'merged_cpp'`, `KIND_DREAD_REPORT = 'dread_report'`, `KIND_ADDRESS_MAP = 'address_map'`, `KIND_SMT_REPORT = 'smt_report'`, `KIND_CODE_MAP = 'code_map'`, `KIND_SKETCH = 'sketch_ino'`, `KIND_SKETCH_READY = 'sketch_ready'`, `KIND_SKETCH_NATIVE = 'sketch_native_cpp'`, `KIND_HEX_BUILD = 'hex_build'`, `KIND_ARDUINO_HEX = 'arduino_hex'`, `KIND_REPORT = 'report'`, `KIND_SIMULIDE_REPORT = 'simulide_report'`, `KIND_TRACE = 'trace'`, `STAGE_ASM = 'asm'`, `STAGE_ASM_SKELETON = 'asm_skeleton'`, `STAGE_IR_SKELETON = 'ir_skeleton'`, `STAGE_SKETCH = 'sketch'`, `STAGE_CPP_STRICT = 'cpp_strict'`, `STAGE_CPP_HEURISTIC = 'cpp_heuristic'`, `STAGE_PSEUDO_C = 'pseudo_c'`, `STAGE_C_SKELETON = 'c_skeleton'`, `STAGE_MERGED_CPP = 'merged_cpp'`

### Функция `stage_relpath(stage: str, project_name: str='sketch') -> str | None`

Относительный путь файла стадии в проекте (None — стадия неизвестна).

### Функция `sha256_file(path: str | Path) -> str`

SHA-256 файла в нижнем регистре (правило проекта).

### Функция `sha256_text(text: str) -> str`

### Класс `Artifact`

Один проверяемый продукт с происхождением.

#### Метод `to_dict(self) -> dict[str, Any]`

#### Метод `from_dict(cls, data: Mapping[str, Any]) -> 'Artifact'`

#### Метод `input_hashes(self) -> dict[str, str]`

### Класс `VerificationRecord`

Вердикт одной проверки над артефактом при зафиксированных входных SHA.

### Функция `combine_verdicts(verdicts: list[str], *, required: int | None=None) -> str`

Сводит вердикты слоёв в один без ложного оптимизма.

### Класс `ArtifactRegistry`

`artifacts.json` проекта: артефакты + вердикты с входными SHA.

#### Метод `__init__(self, project_dir: str | Path | None=None)`

#### Метод `registry_path(self) -> Path | None`

#### Метод `load(cls, project_dir: str | Path) -> 'ArtifactRegistry'`

#### Метод `save(self) -> Path | None`

#### Метод `_relative(self, path: str | Path | None) -> str`

#### Метод `register_file(self, kind: str, path: str | Path, *, inputs: Mapping[str, str] | None=None, generator: str='', generator_version: str=GENERATOR_VERSION, mcu: str='', f_cpu: int | None=None, board_id: str='', fqbn: str='', status: str='ok', meta: Mapping[str, Any] | None=None, artifact_id: str | None=None) -> Artifact`

Регистрирует существующий файл; SHA считается сейчас, а не из памяти.

#### Метод `register_text(self, kind: str, text: str, *, path: str | Path | None=None, inputs: Mapping[str, str] | None=None, generator: str='', generator_version: str=GENERATOR_VERSION, mcu: str='', f_cpu: int | None=None, board_id: str='', fqbn: str='', status: str='ok', meta: Mapping[str, Any] | None=None, artifact_id: str | None=None) -> Artifact`

Регистрирует текстовый артефакт (SHA текста; файл при необходимости пишет вызывающий).

#### Метод `get(self, artifact_id: str) -> Artifact | None`

#### Метод `by_kind(self, kind: str) -> list[Artifact]`

#### Метод `latest(self, kind: str) -> Artifact | None`

#### Метод `_stale_detail(recorded: Mapping[str, str], current: Mapping[str, str]) -> str | None`

#### Метод `stale_reason(self, artifact_id: str, current_inputs: Mapping[str, str]) -> str | None`

Причина устаревания артефакта при текущих SHA входов, иначе None.

#### Метод `record_verification(self, artifact_id: str, check: str, verdict: str, *, detail: str='', inputs: Mapping[str, str] | None=None) -> VerificationRecord`

#### Метод `verdict_for(self, artifact_id: str, check: str, current_inputs: Mapping[str, str] | None=None) -> str`

Последний вердикт проверки; `STALE`, если входы изменились с тех пор.

#### Метод `overall_verdict(self, artifact_id: str, checks: list[str], current_inputs: Mapping[str, str] | None=None) -> str`

## `core.backends`

## `core.backends._avr_disasm`

> Модуль:
> Собственный линейный AVR-дизассемблер (чистый Python, без внешних утилит).
>
> Зачем: путь через rizin `pdj` для AVR на части машин даёт битый свип
> (потеря выравнивания, `invalid` на каждой второй инструкции), а capstone
> без AVR и avr-objdump могут отсутствовать. Размеры инструкций AVR
> детерминированы (2 байта, `jmp`/`call`/`lds`/`sts` — 4), поэтому свип по
> сырым байтам всегда остаётся выровненным, а текст инструкций формируется
> по таблице кодировок в стиле GNU objdump (адреса переходов — байтовые
> `0x...`, относительные переходы — абсолютные цели).
>
> Таблица паттернов (маска/значение/размер) сверена с ISA AVR; порядок
> записей важен: используется первое совпадение маски (как в декодерах
> классических дизассемблеров).

Константы модуля: `_TABLE = (('adc', 7168, 64512, 2, 'rdddddrrrr'), ('add', 3072, 64512, 2, 'rdddddrrrr')…`

### Функция `_sx(v: int, bits: int) -> int`

### Функция `_rd5(w: int) -> int`

### Функция `_rr5(w: int) -> int`

### Функция `_rd4(w: int) -> int`

### Функция `_a6(w: int) -> int`

### Функция `_q(w: int) -> int`

### Функция `_f_unique(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_ddddd(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_dddd16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_rd_bit(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_k4(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_a5_bit(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_in(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_out(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_k8_rd(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_k6_pair(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_two_reg(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_mul16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_movw(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_muls(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_br7(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_br12(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_k22(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_load32(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_store32(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_load16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_store16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_f_spm(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]`

### Функция `_ptr_load(ptr: str) -> _Fmt`

### Функция `_ptr_store(ptr: str) -> _Fmt`

### Функция `_q_load(reg: str) -> _Fmt`

### Функция `_q_store(reg: str) -> _Fmt`

### Функция `decode_avr_word(w0: int, w1: Optional[int], pc: int) -> Tuple[str, str, int]`

Декодирует одно слово (и при необходимости следующее) по адресу `pc`.

### Функция `disassemble_avr_segment(raw: bytes, start: int) -> List[Tuple[int, str, str, str]]`

Линейный свип сегмента: `[(addr, bytes_hex_spaced, mnemonic, ops), ...]`.

## `core.backends._common`

> Модуль:
> Общие утилиты для многоархитектурных бэкендов дизассемблирования.

Константы модуля: `SUBPROCESS_TIMEOUT_SEC = 90`

### Функция `win_creation_flags() -> int`

### Функция `format_addr(addr: int, address_bits: int=32) -> str`

### Функция `load_firmware_segments(firmware_path: Path, default_base_addr: int=0, max_file_bytes: int=DEFAULT_MAX_FILE_BYTES, max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES) -> List[Tuple[str, int, bytes]]`

Загружает прошивку (.hex/.bin) в список `[(section_name, start_addr, raw_bytes), ...]`. Для сырых `.bin` применяется `default_base_addr` из профиля МК (напр. 0x08000000 для STM32).

### Функция `parse_cortex_m_vector_table(raw_bytes: bytes, base_addr: int, core_vectors: Dict[int, str]) -> Tuple[Optional[int], Dict[int, str], List[Dict[str, Any]]]`

Извлекает Initial SP и адреса обработчиков из таблицы векторов ARM Cortex-M (снимая младший Thumb-бит LSB `& ~1`). Возвращает `(initial_sp, vector_table_by_slot, entry_points)`.

### Функция `build_generic_asm_result(*, backend_id: str, source_name: str, mcu_type: str, profile: Dict[str, Any], segments: List[Dict[str, Any]], instructions: List[Tuple[int, str, str, str, str]], call_targets: Dict[int, List[int]], entry_points: Optional[List[Dict[str, Any]]]=None, vector_table: Optional[Dict[int, str]]=None, read_only: bool=True, extra_header: Optional[List[str]]=None) -> Dict[str, Any]`

Собирает единый структурированный словарь результата `disassemble()`.

## `core.backends.avr_backend`

> Модуль:
> Бэкенд дизассемблирования и ассемблирования прошивок AVR (ATmega328P / Arduino и др.).
> Реализует контракт BaseBackend:
> 1. Безопасная загрузка Intel HEX / BIN через core.hex_utils (защита от OOM).
> 2. Двухпроходный парсинг avr-objdump (-D -z) в пересобираемый GNU Assembly (.S)
>    с сохранением данных (.word/unknown -> .byte) и восстановлением меток.
> 3. Сборка обратно в .hex или .bin через avr-as + avr-gcc/avr-ld + avr-objcopy
>    с таймаутами и блокировкой .incbin/.include.
> 4. Полный цикл round_trip_verify через BinaryVerifier.compare_files.

Константы модуля: `_MIN_ERASED_RUN = 32`, `_SUBPROCESS_TIMEOUT_SEC = 60`

### Функция `_win_creation_flags() -> int`

### Функция `_objdump_machine(avr_arch: str) -> str`

Имя архитектуры для ``avr-objdump -m``.

### Функция `_truncated_as_data(objdump_text: str, end: int) -> str`

Команду, не уместившуюся до конца образа, выдаёт как данные — только её настоящие байты.

### Функция `_unsupported_mnemonics(avr_arch: str) -> frozenset[str]`

Мнемоники, которые avr-objdump может «увидеть» в данных, а avr-as не соберёт.

### Функция `_is_branch_or_jump(mnem: str) -> bool`

### Функция `_extract_target_addr(addr: int, byte_len: int, mnem: str, ops: str, comment: str) -> Optional[int]`

Извлекает абсолютный целевой адрес перехода из операндов или комментария objdump.

### Функция `_check_asm_safety(asm_text: str) -> Optional[str]`

Запрещает директивы .include / .incbin для защиты от чтения локальных файлов.

### Функция `_extract_segments_from_asm(asm_text: str) -> List[Dict[str, Any]]`

Извлекает карту сегментов из служебных комментариев '; @section .name 0xADDR'.

### Функция `_erased_runs(instructions: List[Tuple[int, List[str], str, str, str, bool]], sections: Dict[int, str], breaks: set[int]) -> Dict[int, Tuple[int, int]]`

Длинные участки стёртой flash: {первый индекс: (индекс после, байт)}.

### Функция `_drop_alignment_byte(output: Path, start: int, size: int) -> None`

Убирает 0x00, которым линкер выравнивает .text нечётной длины (только в конце образа).

### Класс `AVRBackend(BaseBackend)`

#### Метод `__init__(self, toolchain: Optional[ToolchainPaths]=None, profile: Optional[dict]=None, custom_bin_dir: Optional[str]=None)`

#### Метод `_get_profile(self, mcu_type: Optional[str]=None) -> dict`

#### Метод `_get_avr_arch(profile: dict) -> str`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `_prepare_segment_binaries(self, firmware_path: Path, temp_dir: Path, max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES) -> Tuple[List[Tuple[str, int, int, Path]], int, List[Dict[str, Any]]]`

Подготавливает один или несколько бинарных файлов сегментов для avr-objdump. Для многосегментного Intel HEX (например, приложение + бутлоадер) каждый сегмент выносится в отдельную секцию .seg_N, чтобы не заполнять разрывы лишними 0xFF.

#### Метод `_run_objdump(self, avr_arch: str, base_addr: int, bin_file: Path) -> str`

#### Метод `_section_size(self, obj_file: Path, name: str) -> Optional[int]`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='atmega328p', max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES) -> dict[str, Any]`

Дизассемблирует прошивку (.hex/.bin) в собираемый GNU ASM + метаданные.

#### Метод `disassemble_to_gnu_asm(self, firmware_path: Union[str, Path], mcu_type: str='atmega328p') -> Tuple[str, Dict[int, str], List[Tuple[str, str]]]`

#### Метод `parse_objdump_to_asm(self, objdump_text: str, mcu_type: str='atmega328p', source_name: str='') -> dict[str, Any]`

Двухпроходный парсинг вывода avr-objdump в собираемый GNU ASM + метаданные.

#### Метод `_parse_section_dumps(self, section_dumps: List[Tuple[str, int, str]], mcu_type: str='atmega328p', source_name: str='') -> dict[str, Any]`

Парсит один или несколько сегментов objdump с общим пространством меток.

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='atmega328p', segments: Optional[List[dict]]=None, allow_includes: bool=False) -> dict[str, Any]`

Собирает GNU ASM файл в .hex или .bin через avr-as, avr-gcc/avr-ld, avr-objcopy.

#### Метод `assemble_and_link(self, asm_file_path: Union[str, Path], output_bin_path: Union[str, Path], mcu_type: str='atmega328p') -> Tuple[bool, str]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='atmega328p') -> dict[str, Any]`

Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация.

#### Метод `verify_asm_file(self, original_firmware: Union[str, Path], asm_file: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='atmega328p', segments: Optional[List[dict]]=None) -> dict[str, Any]`

Пересобирает существующий (отредактированный) .asm и сверяет с оригиналом.

## `core.backends.avrpy_backend`

> Модуль:
> Встроенный AVR-дизассемблер на чистом Python (`avrpy`).
>
> Не требует внешних утилит: линейный свип по байтам прошивки с размерами
> инструкций из таблицы кодировок AVR (`core/backends/_avr_disasm.py`).
> Нужен как надёжный fallback, когда недоступны avr-objdump (GNU binutils)
> и capstone с поддержкой AVR, а rizin на конкретной машине даёт битый
> свип для AVR. Вход: Intel HEX / raw BIN (как у остальных generic-бэкендов)
> и ELF32/ELF64 (секции программной памяти извлекаются напрямую).

Константы модуля: `_ELF_FLASH_ADDR_LIMIT = 8388608`

### Функция `_elf_segments(data: bytes) -> List[Tuple[str, int, bytes]]`

Извлекает ALLOC PROGBITS-секции программной памяти из ELF32/ELF64.

### Класс `AvrPyBackend(BaseBackend)`

Встроенный (без внешних инструментов) дизассемблер AVR. Только чтение.

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='atmega2560') -> dict[str, Any]`

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='atmega2560', segments: Optional[List[dict]]=None) -> dict[str, Any]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='atmega2560') -> dict[str, Any]`

## `core.backends.base_backend`

### Класс `BaseBackend(ABC)`

Абстрактный интерфейс платформы МК/ЭБУ для дизассемблирования и (опционально) сборки.

#### Метод `_temp_dir(self, prefix: str) -> tempfile.TemporaryDirectory`

Временный каталог бэкенда: под temp_root (создаётся), иначе системный.

#### Метод `capabilities(self) -> Dict[str, bool]`

#### Метод `supports_mcu(self, architecture: str) -> bool`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

Проверяет доступность необходимых CLI-утилит/библиотек: (ok, missing_tools).

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='atmega328p') -> dict[str, Any]`

Дизассемблирует прошивку (.hex/.bin) в листинг и структурированные метаданные.

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='atmega328p', segments: Optional[List[dict]]=None) -> dict[str, Any]`

Собирает .asm обратно в .hex или .bin для верификации бит-в-бит.

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='atmega328p') -> dict[str, Any]`

Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация.

#### Метод `verify_asm_file(self, original_firmware: Union[str, Path], asm_file: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='atmega328p', segments: Optional[List[dict]]=None) -> dict[str, Any]`

Пересобирает отредактированный .asm и сверяет с оригиналом.

## `core.backends.capstone_backend`

> Модуль:
> Опциональный in-process бэкенд на базе библиотеки Capstone (`pip install capstone`).
>
> Не требует внешних CLI-утилит и подходит для быстрого read-only дизассемблирования
> ARM Cortex-M (Thumb), RISC-V, PowerPC (включая big-endian ЭБУ), TriCore и AVR.

### Функция `_resolve_capstone_arch_mode(prof: Dict[str, Any]) -> Tuple[int, int]`

### Класс `CapstoneBackend(BaseBackend)`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='stm32f103c8') -> dict[str, Any]`

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='stm32f103c8', segments: Optional[List[dict]]=None) -> dict[str, Any]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='stm32f103c8') -> dict[str, Any]`

## `core.backends.ghidra_backend`

> Модуль:
> Адаптер для Ghidra Headless (`analyzeHeadless`).
>
> Поддерживает глубокий анализ и экспорт функций/листинга для ARM Cortex-M,
> RISC-V, TriCore (Bosch MED17/EDC17), PowerPC (MED9) и AVR при наличии
> установленной Ghidra (`GHIDRA_INSTALL_DIR` или `custom_ghidra_dir` в настройках).

Константы модуля: `_GHIDRA_TIMEOUT_SEC = 240`, `_GHIDRA_EXPORT_SCRIPT = '# Export functions and disassembly to JSON (MCU Reconstruction IDE)\nimport …`

### Функция `find_analyze_headless(custom_ghidra_dir: Optional[Union[str, Path]]=None) -> Optional[Path]`

### Класс `GhidraHeadlessBackend(BaseBackend)`

#### Метод `__init__(self, custom_ghidra_dir: Optional[Union[str, Path]]=None)`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='tc1796_ecu') -> dict[str, Any]`

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='tc1796_ecu', segments: Optional[List[dict]]=None) -> dict[str, Any]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='tc1796_ecu') -> dict[str, Any]`

## `core.backends.objdump_backend`

> Модуль:
> Универсальный GNU binutils (`objdump`) бэкенд для ARM Cortex-M, RISC-V, PowerPC и TriCore.
>
> Работает в режиме анализа (read-only disassembly) без запуска системной оболочки, поддерживает
> многосегментные Intel HEX, сырые BIN с базовым адресом из профиля МК и
> автоматический разбор таблицы векторов ARM Cortex-M (Thumb LSB).

### Функция `_find_prefixed_tool(prefix: str, tool: str, search_dirs: List[Path]) -> Optional[Path]`

### Класс `GenericObjdumpBackend(BaseBackend)`

#### Метод `__init__(self, search_dirs: Optional[List[Union[str, Path]]]=None)`

#### Метод `_find_objdump(self, mcu_type: Optional[str]) -> Tuple[Optional[Path], List[str]]`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='stm32f103c8') -> dict[str, Any]`

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='stm32f103c8', segments: Optional[List[dict]]=None) -> dict[str, Any]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='stm32f103c8') -> dict[str, Any]`

## `core.backends.registry`

> Модуль:
> Центральный реестр и фабрика бэкендов дизассемблирования (`BackendRegistry`).
>
> Автоматически подбирает лучший доступный бэкенд под выбранный профиль МК/ЭБУ
> (с учётом `preferred_backends` из `MCU_PROFILES` и явного предпочтения пользователя).

### Класс `BackendRegistry`

Реестр доступных бэкендов (AVR, GNU objdump, Capstone, Rizin, Ghidra).

#### Метод `__init__(self) -> None`

#### Метод `register(self, backend_id: str, factory: BackendFactory) -> None`

#### Метод `create(self, backend_id: str, *, toolchain: Optional[ToolchainPaths]=None, extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]]=None) -> BaseBackend`

#### Метод `select_for_mcu(self, mcu_type: str, *, preferred: str='auto', toolchain: Optional[ToolchainPaths]=None, extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]]=None) -> Tuple[BaseBackend, bool, List[str]]`

Выбирает бэкенд для `mcu_type`. Возвращает `(backend_instance, tools_ready, missing_tools)`. Если ни один из кандидатов не готов, возвращает первый совместимый с понятным списком отсутствующих инструментов.

#### Метод `probe_all(self, mcu_type: Optional[str]=None, *, toolchain: Optional[ToolchainPaths]=None, extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]]=None) -> List[Dict[str, Any]]`

Возвращает диагностическую сводку по всем зарегистрированным бэкендам.

### Функция `build_default_backend_registry() -> BackendRegistry`

## `core.backends.rizin_backend`

> Модуль:
> Адаптер для Rizin / Radare2 CLI (`rizin` / `r2`).
>
> Рекомендуется для прошивок ЭБУ (Infineon TriCore, PowerPC e200) и сложных
> ARM Cortex-M / RISC-V образов, где требуется анализ функций (`aaa`, `aflj`)
> и графа вызовов. Запускается строго без системной оболочки, в неинтерактивном режиме
> с `-N` (без rc-скриптов), `-e cfg.sandbox=true` и таймаутом.

Константы модуля: `_MAX_DISASM_INSNS = 25000`

### Функция `_is_radare2(exe: Path) -> bool`

### Функция `_rz_dialect(exe: Path) -> Dict[str, str]`

Возвращает имена команд с учётом разницы синтаксиса Rizin 0.9+ и Radare2.

### Функция `_analysis_cmds(level: str) -> List[str]`

Для сырых прошивок без ELF-символов `aa` дополняем `aac` (анализ вызовов).

### Функция `_rz_env(sleigh_dir: Optional[Path]=None) -> Dict[str, str]`

### Функция `_safe_json_loads(text: str) -> Any`

### Функция `_parse_tagged_rz_output(text: str, m_var: str, m_pdg: str, all_vars: Dict[int, Any], decompiled: Dict[int, str]) -> None`

### Функция `_iter_rizin_candidates(base_dir: Path) -> List[Path]`

Ищет исполняемые файлы rizin / r2 в каталоге, bin/ и вложенных папках Cutter-*/rizin-*.

### Функция `_find_rizin_binary(custom_path: Optional[Union[str, Path]]=None) -> Optional[Path]`

### Функция `_avr_sweep_intact(seg_insns: List[Tuple[int, str, str, str]], start: int, raw: bytes) -> bool`

Проверяет, что свип rizin по AVR-сегменту непрерывен и байты совпадают.

### Класс `RizinBackend(BaseBackend)`

#### Метод `__init__(self, custom_rizin_path: Optional[Union[str, Path]]=None)`

#### Метод `check_tools(self, mcu_type: Optional[str]=None) -> tuple[bool, list[str]]`

#### Метод `get_version_info(self) -> Dict[str, Any]`

Возвращает сведения о найденном Rizin и наличии плагина rz-ghidra.

#### Метод `decompile_function(self, input_firmware: Union[str, Path], address: int, mcu_type: str='atmega328p') -> Dict[str, Any]`

Декомпилирует функцию по адресу через Rizin + плагин rz-ghidra (`pdg`).

#### Метод `analyze_firmware(self, input_firmware: Union[str, Path], mcu_type: str='atmega328p', *, level: str='aa', include_vars: bool=True, include_xrefs: bool=True, include_decompile: bool=False, max_vars_funcs: int=200, max_decompile: int=25) -> Dict[str, Any]`

Выполняет анализ прошивки в Rizin и извлекает `aflj` (функции), `axlj`/`axj` (xrefs), опционально `afvlj`/`afvj` (локальные переменные/аргументы) и `pdg` (псевдо-C через `rz-ghidra`).

#### Метод `get_function_cfg(self, input_firmware: Union[str, Path], address: int, mcu_type: str='atmega328p') -> Dict[str, Any]`

Возвращает CFG функции из Rizin (`agf json @ addr` или `agfj @ addr` для r2).

#### Метод `_find_sleigh_home(exe: Path) -> Optional[Path]`

Ищет каталог `rz_ghidra_sleigh` рядом с `rizin.exe` (в т.ч. в портативной сборке Cutter).

#### Метод `_run_rizin_cmd(self, exe: Path, bin_file: Path, *, arch: str, bits: int, base_addr: int, big_endian: bool, cpu: Optional[str], commands: str, with_sleigh: bool=False, stderr_out: Optional[List[str]]=None) -> str`

#### Метод `disassemble(self, input_firmware: Union[str, Path], output_asm: Optional[Union[str, Path]]=None, mcu_type: str='tc1796_ecu') -> dict[str, Any]`

#### Метод `assemble(self, asm_path: Union[str, Path], output_path: Union[str, Path], mcu_type: str='tc1796_ecu', segments: Optional[List[dict]]=None) -> dict[str, Any]`

#### Метод `round_trip_verify(self, original_firmware: Union[str, Path], asm_output: Union[str, Path], reassembled_output: Union[str, Path], mcu_type: str='tc1796_ecu') -> dict[str, Any]`

## `core.behavioral_verifier`

> Модуль:
> Модуль поведенческой верификации прошивок (I/O Equivalence Testing).
> Сравнивает наблюдаемое поведение оригинального и восстановленного бинарников.
> Не выдаёт совпадение пустых/неполных наблюдений за доказательство эквивалентности.

### Класс `BehavioralVerifier`

Верификатор функционального соответствия I/O оригинальной и восстановленной прошивок.

#### Метод `__init__(self, emulator: Optional[EmulatorEngine]=None)`

#### Метод `compare_executions(self, orig_res: ExecutionResult, recon_res: ExecutionResult) -> Dict[str, Any]`

Сравнивает только наблюдаемые каналы и сообщает о неполном покрытии.

#### Метод `run_full_verification(self, orig_bin: Union[str, Path], recon_bin: Union[str, Path], stimuli: List[StimulusSequence], mcu_type: Optional[str]=None, f_cpu: Optional[int]=None) -> Dict[str, Any]`

Запускает серию стимулов; неполное наблюдение не считается успешным тестом.

#### Метод `verify_io_equivalence(self, original_hex: Union[str, Path], reconstructed_hex: Union[str, Path], test_suite: Optional[List[Union[StimulusSequence, Dict[str, Any]]]]=None, mcu_type: str='atmega328p', f_cpu: Optional[int]=None) -> Dict[str, Any]`

Контрактный метод для GUI и тестов этапа 4.

## `core.binary_verifier`

> Модуль:
> Модуль побитовой верификации (Bit-Exact Verification #1).
> Сравнивает декодированные образы прошивок (.hex/.ihx/.ihex, .bin, bytes) без
> аллокации пустых дыр в разреженных Intel HEX и с ограничением числа хранимых
> расхождений в памяти.

Константы модуля: `DEFAULT_MAX_MISMATCHES = 1000`

### Функция `_popcount_byte(value: int) -> int`

### Функция `_format_address(addr: int) -> str`

### Функция `_build_report(result: Dict[str, Any]) -> str`

### Функция `_compare_images(orig: FirmwareImage, recon: FirmwareImage, max_mismatches: int=DEFAULT_MAX_MISMATCHES) -> Dict[str, Any]`

### Класс `BinaryVerifier`

Инструмент побитовой валидации и сравнения образов прошивок.

#### Метод `compare_files(cls, orig_source: Union[str, Path, bytes], recon_source: Union[str, Path, bytes], max_mismatches: int=DEFAULT_MAX_MISMATCHES, max_file_bytes: int=DEFAULT_MAX_FILE_BYTES, max_span_bytes: Optional[int]=DEFAULT_MAX_SPAN_BYTES, max_populated_bytes: int=DEFAULT_MAX_POPULATED_BYTES) -> Dict[str, Any]`

Каноническое побитовое сравнение двух прошивок (.hex/.bin/bytes). Возвращает структурированный словарь с метриками и отчётом.

#### Метод `verify_bit_exact(cls, orig_bin: Union[str, Path, bytes], recon_bin: Union[str, Path, bytes], max_mismatches: int=DEFAULT_MAX_MISMATCHES) -> Tuple[bool, List[Dict[str, Any]], str]`

Упрощённый метод побитовой верификации. Возвращает: (is_match, mismatches, diff_report).

## `core.config_manager`

Константы модуля: `APP_CONFIG_DIR_NAME = 'MCUReconstructionIDE'`, `DEFAULT_SETTINGS = {'agent_max_steps': 12, 'agent_mode': 'auto', 'agent_review_before_apply': Tr…`, `RECENT_PROJECTS_LIMIT = 10`, `_THEME_ALIASES = {'one_dark': 'dark'}`

### Функция `_os_config_dir() -> Path`

Исторический каталог настроек в профиле пользователя ОС.

### Функция `_os_tools_dir() -> Path`

Исторический каталог локальных утилит в профиле пользователя ОС.

### Функция `_writable_app_dir(path: Path) -> bool`

Можно ли писать в каталог внутри папки приложения (портативный режим).

### Функция `get_default_config_dir() -> Path`

Каталог настроек: <папка приложения>/config (портативно).

### Функция `get_default_tools_dir() -> Path`

Каталог локально установленных утилит: <папка приложения>/tools.

### Функция `_migrate_legacy_rizin(local_tools: Path) -> None`

Однократно переносит ранее установленный rizin из ОС-каталога в папку приложения.

### Класс `ConfigManager`

#### Метод `__init__(self, config_path: Path | None=None)`

#### Метод `_migrate_os_settings(self) -> None`

Первый запуск после переноса настроек в папку приложения: файл из пользовательского каталога ОС перемещается (не копируется — API-ключи не должны жить в двух местах одновременно).

#### Метод `_rewrite_migrated_paths(self) -> None`

Пути инструментов в настройках со старыми ОС-префиксами переписываются на новые каталоги в папке приложения.

#### Метод `load(self) -> None`

#### Метод `save(self) -> bool`

Атомарно сохраняет настройки с ограниченными правами (0o600 на POSIX).

#### Метод `get(self, key: str, default: Any=None) -> Any`

#### Метод `set(self, key: str, value: Any) -> bool`

#### Метод `update(self, values: dict[str, Any]) -> bool`

Пакетно обновляет несколько параметров за одну запись на диск.

#### Метод `recent_project_list(self) -> list[str]`

Сырой список недавних проектов из настроек (строки, без повторов, в сохранённом порядке). Значения из файла не доверяются: всё, что не строка или пусто, отбрасывается.

#### Метод `remember_project(self, path: str | Path, limit: int=RECENT_PROJECTS_LIMIT) -> list[str]`

Запомнить проект как последний открытый и самый свежий в списке недавних (дедупликация, обрезка по limit). Возвращает актуальный список недавних.

#### Метод `forget_project(self, path: str | Path) -> list[str]`

Убрать проект из недавних (и из last_project, если совпал). Возвращает актуальный список недавних.

#### Метод `clear_recent_projects(self) -> list[str]`

Очистить список недавних проектов и последний проект.

#### Метод `prune_recent_projects(self) -> list[str]`

Отбросить из недавних каталоги, которых больше не существует; last_project при этом переводится на первый оставшийся (или пусто). Возвращает актуальный список недавних.

#### Метод `last_opened_project(self) -> str`

Путь последнего открытого проекта ("" — не задан).

## `core.cpp_compiler`

Константы модуля: `_COMPILE_TIMEOUT_SEC = 30`, `_OBJCOPY_TIMEOUT_SEC = 30`, `BUILD_INFO_SUFFIX = '.build.json'`

### Функция `parse_avr_static_sram(objdump_headers: str) -> int | None`

Count allocated AVR .data/.bss/.noinit in ELF section headers.

### Функция `parse_avr_static_sram_end(objdump_headers: str) -> int | None`

Exclusive physical AVR SRAM address of the highest allocated RAM section.

### Функция `build_info_path(hex_path: str | Path) -> Path`

### Функция `_sha256_text(text: str) -> str`

### Функция `stale_build_reason(hex_path: str | Path, source: str | None=None, *, mcu_type: str | None=None, f_cpu: int | None=None) -> str | None`

Reject a build stale against the edited source, selected MCU or clock.

### Функция `normalize_cpp_identifiers(cpp_code: str) -> tuple[str, list[str]]`

Repairs common non-C identifiers emitted from Rizin/Ghidra pseudocode.

### Функция `check_cpp_safety(cpp_code: str) -> str | None`

Базовая статическая проверка C/C++ перед передачей в локальный компилятор. Блокирует #include с абсолютными путями / '..', #include_next, #embed и .incbin/.include. Учитывает склейку строк через '\' и многострочные блоки inline-asm.

### Функция `find_forbidden_asm_directive(asm_text: str) -> str | None`

Ищет в итоговом ассемблере директивы, способные прочитать посторонний файл.

### Функция `parse_gcc_diagnostics(text: str) -> list[dict]`

Разобрать вывод GCC/AVR-G++ в структурированные диагностики.

### Функция `_strip_include_trace(stderr: str) -> str`

Убирает из stderr служебный вывод `-H`, оставляя диагностику.

### Функция `_temp_parent(temp_root) -> str | None`

Каталог для TemporaryDirectory: temp_root (создаётся при необходимости) или None — системный TEMP (инструменты/тесты без проектного контекста).

### Класс `CppCompiler`

#### Метод `__init__(self, custom_bin_dir: str | Path | None=None, toolchain: ToolchainPaths | None=None)`

#### Метод `check_tools(self) -> bool`

#### Метод `_run(self, cmd: list[str], cwd: str | Path, timeout: int=_COMPILE_TIMEOUT_SEC)`

#### Метод `_system_include_dirs(self, compiler, gcc_mcu: str, work_dir: Path) -> list[Path]`

Каталоги `#include <...>` самого тулчейна (кешируются).

#### Метод `_library_include_dirs(self, cpp_code: str, extra_include_dirs=()) -> list[Path]`

Каталоги для `-I`: установленные библиотеки под `#include` кода (Arduino15/sketchbook, поиск в core.dependencies) + явно переданные каталоги (свои заголовки проекта, напр. каталог скетча).

#### Метод `_foreign_include(self, compiler, gcc_mcu: str, work_dir: Path, stderr: str, extra_allowed=()) -> str | None`

Первый подключённый файл вне временного каталога, тулчейна и явно разрешённых каталогов (библиотеки/`-I` проекта) — по выводу `-H`.

#### Метод `compile_cpp(self, cpp_code: str, output_hex: Path, mcu_type: str='atmega328p', f_cpu: int | None=None, *, diagnostic_elf: Path | None=None, extra_include_dirs=(), temp_root=None) -> dict`

Собирает C++ в HEX; optional exact linked ELF for diagnostics only.

#### Метод `_record_build(self, output_hex: Path, source: str, mcu_type: str, f_cpu: int | None, result: dict) -> None`

#### Метод `_compile_cpp(self, cpp_code: str, output_hex: Path, mcu_type: str, f_cpu: int | None, diagnostic_elf: Path | None=None, extra_include_dirs=(), temp_root=None) -> dict`

#### Метод `check_syntax(self, cpp_code: str, mcu_type: str='atmega328p', f_cpu: int | None=None, *, extra_include_dirs=(), temp_root=None) -> dict`

Быстрая проверка синтаксиса и предупреждений через avr-g++ -fsyntax-only.

## `core.debugger`

> Модуль:
> Хост-отладчик AVR поверх существующего подмножества исполнителя.
>
> Это не cycle-accurate симулятор железа и не эмулятор периферии: шаг —
> семантика `avr_executor` для заявленного подмножества инструкций
> (`SUPPORTED_INSTRUCTION_FORMS`). Неподдержанная инструкция **останавливает**
> отладку с явной причиной `unsupported_instruction` — тихо пропустить её
> и продолжить нельзя (иначе покрытие и состояние лгут).
>
> Возможности: breakpoints по адресу/функции, step-into / step-over /
> step-out, continue до breakpoint или лимита шагов, стек вызовов из
> фактических переходов `call`/`ret`, watch регистров и памяти, журнал
> исполненных PC и покрытие инструкций/ветвей внутри выбранной функции.
> Qt-независимое ядро: GUI-док только отображает его состояние.

Константы модуля: `STOP_STEP = 'step'`, `STOP_BREAKPOINT = 'breakpoint'`, `STOP_STEP_OVER = 'step_over'`, `STOP_STEP_OUT = 'step_out'`, `STOP_STEP_LIMIT = 'step_limit'`, `STOP_UNSUPPORTED = 'unsupported_instruction'`, `STOP_MISSING = 'missing_instruction'`, `STOP_FINISHED = 'finished'`, `_FLAG_BITS = {'C': 0, 'H': 5, 'I': 7, 'N': 2, 'S': 4, 'T': 6, 'V': 3, 'Z': 1}`

### Функция `_hex(address: int) -> str`

### Класс `Breakpoint`

#### Метод `address_hex(self) -> str`

### Класс `DebugStop`

#### Метод `pc_hex(self) -> str`

#### Метод `to_dict(self) -> dict[str, Any]`

### Класс `AvrDebugger`

Отладочная сессия над IR-программой и состоянием avr_executor.

#### Метод `__post_init__(self) -> None`

#### Метод `_function_at(self, pc: int) -> Optional[Any]`

#### Метод `_frame(self, pc: int, call_site: Optional[int]) -> dict[str, Any]`

#### Метод `current_function_name(self) -> str`

#### Метод `pc(self) -> int`

#### Метод `set_breakpoint(self, address: int, *, enabled: bool=True, temporary: bool=False) -> Breakpoint`

#### Метод `set_function_breakpoint(self, entry: int) -> Breakpoint`

#### Метод `clear_breakpoint(self, address: int) -> bool`

#### Метод `toggle_breakpoint(self, address: int) -> Breakpoint`

#### Метод `_breakpoint_at(self, pc: int) -> Optional[Breakpoint]`

#### Метод `_step_once(self) -> DebugStop`

#### Метод `step(self) -> DebugStop`

Шаг с входом в вызываемые функции (step-into).

#### Метод `step_over(self) -> DebugStop`

Шаг через вызов: call/rcall выполняется до return-site.

#### Метод `step_out(self) -> DebugStop`

Выполнить до выхода из текущей функции (ret в вызывающего).

#### Метод `_finished(self, detail: str) -> DebugStop`

#### Метод `continue_run(self, *, max_steps: int=100000) -> DebugStop`

Выполнять до breakpoint (цели не проверяются до первого шага), лимита или отказа.

#### Метод `snapshot(self) -> dict[str, Any]`

Снимок для монитора: регистры, флаги SREG поимённо, SP/PC, стек.

#### Метод `watch(self, register: int) -> None`

#### Метод `read_register(self, register: int) -> int`

#### Метод `write_register(self, register: int, value: int) -> None`

#### Метод `read_memory(self, address: int) -> int`

#### Метод `write_memory(self, address: int, value: int) -> None`

#### Метод `coverage(self, entry: Optional[int]=None) -> dict[str, Any]`

Покрытие инструкций/ветвей функции по фактически исполненным шагам.

#### Метод `trace_summary(self) -> dict[str, Any]`

## `core.dependencies`

> Модуль:
> Зависимости проекта: заголовки вариантов × тулчейны × Arduino-ядро.
>
> Отчёт для IDE («Зависимости»): какие `#include` встречаются в сгенерированных
> вариантах, чем каждый заголовок обеспечивается (avr-libc тулчейна, ядро
> Arduino, известная библиотека, неизвестно), какие бинарники тулчейна найдены,
> установлено ли нужное ядро arduino-cli и фактически ли установлена библиотека
> (поиск заголовка в каталогах библиотек Arduino15/sketchbook). Отчёт сам сеть
> не использует и ничего не устанавливает: для отсутствующих известных
> библиотек он лишь называет команду `arduino-cli lib install <имя>`; установка
> в GUI — отдельное явное действие пользователя кнопкой в диалоге зависимостей.

Константы модуля: `_STD_HEADERS = {'algorithm', 'assert.h', 'cmath', 'cstddef', 'cstdint', 'cstdio', 'cstdlib',…`, `_ARDUINO_CORE_HEADERS = {'arduino.h', 'client.h', 'hardwareserial.h', 'ipaddress.h', 'pins_arduino.h'…`, `_KNOWN_LIBRARIES = {'aafont.h': ('AdafruitGFX', False), 'eeprom.h': ('EEPROM', True), 'ethernet.…`

### Функция `scan_includes(source_text: str) -> list[str]`

Уникальные `#include` исходника в порядке первого появления.

### Функция `classify_header(header: str) -> dict[str, Any]`

Категория заголовка и ответственный за него компонент.

### Функция `sanitize_library_names(names) -> list[str]`

Имена библиотек для `arduino-cli lib install`: только безопасные токены (без пробелов, разделителей путей и метасимволов оболочки), без дублей.

### Функция `missing_include_hint(text: str) -> dict[str, Any] | None`

Подсказка по первой ошибке «X.h: No such file or directory» в выводе компилятора: какой компонент отвечает за заголовок и как его установить.

### Функция `library_search_roots(arduino15_roots=None) -> list[Path]`

Каталоги установленных библиотек Arduino: `<Arduino15>/libraries` каждого обнаруженного корня данных + sketchbook (`Documents/Arduino/ libraries`, `~/Arduino/libraries`). Существующие каталоги, без дублей.

### Функция `find_header_include_dir(header: str, roots=None) -> Path | None`

Каталог для `-I`, под которым компилятор найдёт заголовок установленной библиотеки (`src/` или корень библиотеки Library Manager); None, если заголовок в установленных библиотеках не найден. Пути с `..`/абсолютные не обслуживаются (их запрещает и проверка безопасности компилятора).

### Функция `find_include_dirs(headers, roots=None) -> dict[str, Path]`

{заголовок: include-каталог} для найденных в библиотеках заголовков.

### Функция `dependency_report(sources: dict[str, str], *, toolchain: Any=None, arduino_compiler: Any=None, board_id: str='', fqbn: str='', library_roots: Any=None) -> dict[str, Any]`

Отчёт зависимостей по вариантам источников.

## `core.docs_viewer`

> Модуль:
> Поиск документации приложения и рендер Markdown в HTML для справки.
>
> Чистый stdlib-модуль без Qt: диалог справки (`gui/widgets/help_dialog.py`)
> берёт список документов из `docs/` через `list_manual_documents()` и рендерит
> их `render_markdown_html()` — подписочное подмножество Markdown (заголовки,
> списки, код, таблицы, цитаты, ссылки), достаточное для MANUAL.md и
> MODULE_REFERENCE.md. Каталог docs ищется: переменная MCU_IDE_DOCS_DIR →
> PyInstaller (_MEIPASS) → каталог репозитория относительно этого файла →
> каталог исполняемого файла → текущий каталог.

Константы модуля: `_PREFERRED_DOCS = ('MANUAL.md', 'MODULE_REFERENCE.md', 'ARCHITECTURE.md')`

### Функция `_candidate_docs_dirs() -> List[Path]`

### Функция `find_docs_dir() -> Optional[Path]`

Каталог с документацией приложения (или None, если не найден).

### Функция `_doc_title(path: Path) -> str`

Заголовок документа: первая строка `# …`, иначе имя файла.

### Функция `list_manual_documents(docs_dir: Optional[Path]=None) -> List[Tuple[str, Path]]`

(название, путь) всех Markdown-документов из docs/.

### Функция `_inline(text: str) -> str`

Инлайн-разметка одного фрагмента: экранирование, код, ссылки, акценты.

### Функция `_is_table_row(stripped: str) -> bool`

### Функция `_is_table_separator(stripped: str) -> bool`

### Функция `_split_row(stripped: str) -> List[str]`

### Функция `render_markdown_html(text: str) -> str`

Рендерит подмножество Markdown в HTML, пригодный для QTextBrowser.

## `core.emulator`

## `core.emulator.emulator_engine`

> Модуль:
> Движок эмуляции микроконтроллеров.
> Поддерживает внешний simavr (если установлен). При отсутствии simavr честно
> возвращает статус недоступности (is_mock=True, success=False), чтобы исключить
> ложноположительную поведенческую верификацию.

### Функция `_win_creation_flags() -> int`

### Класс `ExecutionResult`

Результаты прогона прошивки в эмуляторе.

### Класс `StimulusSequence`

Набор входных стимулов для подачи в микроконтроллер во время эмуляции.

### Класс `EmulatorEngine`

Движок эмуляции прошивок на базе simavr.

#### Метод `__init__(self, toolchain: Optional[Any]=None, profile: Optional[Any]=None)`

#### Метод `_get_simavr_path(self) -> Optional[Path]`

#### Метод `is_available(self) -> bool`

Возвращает True, если в системе найден реальный бинарник simavr.

#### Метод `_get_gcc_mcu(self, mcu_type: Optional[str]=None) -> str`

#### Метод `_get_f_cpu(self, mcu_type: Optional[str]=None, f_cpu: Optional[int]=None) -> str`

#### Метод `run_execution(self, firmware_path: Union[str, Path], stimulus: Optional[StimulusSequence]=None, mcu_type: Optional[str]=None, f_cpu: Optional[int]=None) -> ExecutionResult`

Запускает прошивку в эмуляторе с заданными входными стимулами.

#### Метод `_run_simavr(self, simavr_path: Path, firmware_path: Path, stimulus: StimulusSequence, mcu_type: Optional[str]=None, f_cpu: Optional[int]=None) -> ExecutionResult`

Запуск через внешний simavr.

#### Метод `_run_unavailable(firmware_path: Path) -> ExecutionResult`

Честно сообщает об отсутствии simavr вместо фиктивного эхо-ответа.

#### Метод `_coerce_stimulus(item: Union[StimulusSequence, dict[str, Any]]) -> StimulusSequence`

#### Метод `run_firmware_test(self, firmware_path: Union[str, Path], test_stimuli: List[Union[StimulusSequence, dict[str, Any]]], mcu_type: str='atmega328p') -> dict[str, Any]`

Запускает серию стимулов на одной прошивке и возвращает структурированный отчёт.

## `core.emulator.simulide_automation`

> Модуль:
> Versioned runner contract for *modified* SimulIDE builds, not stock SR2.
>
> A runner must implement `--mcu-ide-capabilities` and `--mcu-ide-run`, accept a
> single JSON request on stdin and return a JSON object on stdout. Never treat a
> process exit or a file's presence alone as observed I/O. Each firmware uses a
> fresh process and a copy of the same source circuit.

Константы модуля: `PROTOCOL = 'mcu-ide-simulide-runner-v1'`

### Функция `_sha256(path: Path) -> str`

### Функция `require_uart_transcript(received: bytes, fragments: list[str]) -> None`

Each expected fragment must occupy its own ordered span of the TX stream.

### Функция `decode_uart_times(reply: dict, byte_count: int, duration_s: float, capture_from_s: float) -> list[int]`

Validate one simulated picosecond timestamp per TX byte (LE uint64 hex).

### Функция `compare_uart_byte_times(original: list[int], reconstructed: list[int], tolerance_s: float) -> dict`

Compare attested same-index TX byte times, not inferred response/command costs.

### Функция `diagnose_uart_after_boundary(original: list[int], reconstructed: list[int], tolerance_s: float, boundary_s: float) -> dict`

Extra bounded TX observation; never replaces full-stream timing verdict.

### Функция `validate_pc_time_windows(reply: dict, requested: list[dict], flash_words: int, *, top_limit: int=128) -> dict`

Attest complete counters and bounded sparse PCs, not execution causality.

### Функция `validate_pc_scheduled_cycles(reply: dict, requested: list[dict], flash_words: int, *, top_limit: int=128) -> dict`

Validate per-step AVR scheduled cycles on exactly the ranked PC windows.

### Функция `validate_pc_irq_partition(reply: dict, requested: list[dict], flash_words: int, *, top_limit: int=128) -> dict`

Partition scheduled cycles by observed IRQ frame state, not by PC symbol.

### Функция `validate_pc_branch_watch(reply: dict, requested: list[dict], flash_words: int, branches: list[int], *, top_limit: int=128) -> dict`

Validate BRBS/BRBC decisions against a full PC histogram, not source cost.

### Функция `validate_pc_entry_address_probes(reply: dict, requested: list[dict], flash_words: int, probes: list[dict], *, top_limit: int=128) -> dict`

Check r25:r24 entry observations partition exact PC visits, not ABI truth.

### Функция `validate_pc_state_probes(reply: dict, requested: list[dict], flash_words: int, probes: list[dict], *, top_limit: int=128) -> dict`

Validate bounded raw AVR/virtual-state snapshots at exact PC visits.

### Функция `validate_flash_pc_watch(reply: dict, addresses: list[int], duration_s: float, serial_inputs: list[dict]) -> dict`

Attest bounded per-HEX PC samples, not dynamic function-call identity.

### Функция `summarize_uart_rx_delivery(trace: dict, inputs: list[dict]) -> dict`

Ordered UART0 decoder bytes for one run, not a software-buffer or causality proof.

### Функция `validate_uart_rx_trace(reply: dict, duration_s: float) -> dict`

Validate bounded receiver/FIFO observations, not a software-buffer proof.

### Функция `validate_uart_rx_enable_trace(reply: dict, duration_s: float, flash_words: int) -> dict`

Validate RXEN changes of selected MCU, not the terminal's transmitted bytes.

### Функция `validate_uart_tx_write_trace(reply: dict, duration_s: float, flash_words: int) -> dict`

Check accepted USART data-register writes, not decoded terminal output.

### Функция `validate_uart_irq_trace(reply: dict, duration_s: float, flash_words: int) -> dict`

Validate RX interrupt dispatch/RETI observations; not ISR buffer writes.

### Функция `validate_loaded_flash(reply: dict, firmware: str | Path) -> None`

Fail closed when the MCU actually executes different Flash than the HEX.

### Функция `validate_physical_sp(reply: dict, duration_s: float) -> dict`

Check a runner's per-instruction AVR SP summary, not heap or collision.

### Функция `validate_scenario(scenario: dict, inventory: dict, circ_id: str) -> dict`

Use explicit circuit endpoint IDs; never infer stimuli from a HEX.

### Класс `SimulIDEAutomation`

#### Метод `__init__(self, runner: str | Path, *, timeout_s: float=120)`

#### Метод `_request(self, flag: str, payload: dict | None=None) -> dict`

#### Метод `capabilities(self) -> dict`

#### Метод `verify(self, circuit: str | Path, circ_id: str, mcu: str, original: str | Path, reconstructed: str | Path, scenario: dict, output_dir: str | Path) -> dict`

## `core.emulator.simulide_controller`

> Модуль:
> SimulIDE 1.1.0-SR2 circuit-file adapter (no remote-control protocol).
>
> SR2 accepts a circuit filename as a command-line argument. Its .sim1/.simu
> format is line-oriented: keep every line intact except the selected MCU's
> Program and Auto_Load attributes. Never edit the user's original circuit.

Константы модуля: `_MCU_NAMES = {'atmega168': {'arduino mini', 'atmega168', 'mega168'}, 'atmega2560': {'ardui…`

### Класс `SimulIDEError(RuntimeError)`

### Функция `_attributes(tag: str) -> dict[str, str]`

### Функция `_read_circuit(path: str | Path) -> str`

### Функция `_is_mcu(attrs: dict[str, str]) -> bool`

### Функция `_circuit_id(attrs: dict[str, str]) -> str`

### Функция `_mcu_entries(text: str) -> list[tuple[re.Match[str], dict[str, str]]]`

Return editable MCU property tags and visible component metadata.

### Функция `list_mcus(circuit: str | Path) -> list[dict[str, str]]`

### Функция `_select(text: str, circ_id: str, expected_mcu: str) -> tuple[re.Match[str], dict[str, str]]`

### Функция `frequency_hz(value: str) -> int | None`

### Функция `_set_attr(tag: str, name: str, value: str) -> str`

### Функция `prepare_circuit(circuit: str | Path, circ_id: str, firmware: str | Path, expected_mcu: str, output: str | Path) -> dict`

Create an isolated circuit pointing at an absolute HEX; does not run simulation.

### Функция `launch_circuit(executable: str | Path, circuit: str | Path) -> None`

## `core.emulator.simulide_indirect_trace`

> Модуль:
> Fail-closed contract for selected AVR indirect data-space observations.
>
> These are decoder addresses before GET_RAM/SET_RAM, not values from memory,
> not direct LDS/STS, not an application's dynamic I/O contract or proof of time.

### Функция `_integer(value: object, low: int, high: int) -> bool`

### Функция `_opcode(word: int) -> tuple[str, str] | None`

### Функция `validate_indirect_data_trace(reply: dict, duration_s: float) -> dict`

## `core.emulator.simulide_inspector`

> Модуль:
> Read-only, bounded inventory of a saved SimulIDE circuit.
>
> No attempt is made to infer a real board from firmware, or to query the
> running simulator. Connector endpoints are literal IDs from the circuit file.

Константы модуля: `_MAX_ITEMS = 20000`, `_MAX_CONNECTORS = 50000`

### Функция `inspect_circuit(path: str | Path) -> dict`

### Функция `discover_example_circuits(executable: str | Path, *, limit: int=100) -> list[Path]`

Find *example* schematics beside an installed SimulIDE, not the user's board.

### Функция `discover_circuits(project_dir: str | Path, *, limit: int=1000) -> list[Path]`

Find local project circuit files only, never scan arbitrary disk/install trees.

## `core.emulator.simulide_sketch_verify`

> Модуль:
> SimulIDE-мастер для сгенерированного скетча.
>
> Сценарий собирается из EvidenceBundle + инвентаризации конкретной схемы
> пользователя, но мастер **не правит схему** и не выдумывает воздействия:
>
> - VCD-каналы предлагаются только для доказанных OUTPUT-пинов, чей точный
>   pinid MCU реально присутствует в схеме; отсутствующие пины перечислены
>   в предложении как пропущенные (их канал останется `NOT_VERIFIED`).
> - Цифровые входы разрешены только через уже подключённый `Voltage Source`
>   на той же сети; события задаёт вызывающий (пользователь), не генератор.
> - UART0-блок возможен только если evidence доказал `Serial.begin(baud)`,
>   в схеме есть `SerialTerm` с тем же baudrate, и вызывающий явно дал
>   строки ввода. Команды никогда не изобретаются из прошивки.
> - Итоговый сценарий обязательно проходит существующий строгий
>   `validate_scenario` (неизвестные pinid/baud/поля отклоняются до запуска).
>
> Запуск пары HEX идёт через управляемый runner (`SimulIDEAutomation`),
> плюс обязательный same-HEX контроль кандидата: два запуска одного HEX
> обязаны совпасть, иначе вердикт — `NOT_VERIFIED` (прибор нестабилен),
> а не PASS/FAIL поведения. Отчёт пишется в отдельный JSON и может быть
> зарегистрирован в `ArtifactRegistry` с входными SHA пары HEX и схемы,
> поэтому правка скетча/схемы сделает вердикт `STALE`.
>
> Qt-независимый модуль: GUI-диалог только подтверждает предложение.

Константы модуля: `SKETCH_VERIFY_GENERATOR = 'simulide_sketch_verify'`, `SKETCH_VERIFY_GENERATOR_VERSION = '1'`

### Класс `SketchVerifyError(ValueError)`

Предложение сценария не может быть собрано надёжно (fail-closed).

### Функция `_as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle`

### Функция `_mcu_pin_labels(inventory: Mapping[str, Any], circ_id: str) -> dict[str, str]`

метка пина (PORTB5/PB5) -> точный pinid этого MCU в схеме.

### Функция `_pinid_for_port_bit(labels: Mapping[str, str], port: str, bit: int) -> Optional[str]`

### Функция `_net_components(inventory: Mapping[str, Any], pinid: str) -> set[str]`

### Функция `_component_types(inventory: Mapping[str, Any]) -> dict[str, str]`

### Функция `voltage_source_pinids(inventory: Mapping[str, Any]) -> set[str]`

pinid-ы, чья сеть содержит подключённый Voltage Source (единственный разрешённый цифровой вход).

### Функция `find_serial_terminals(inventory: Mapping[str, Any], baud: int) -> list[dict[str, Any]]`

SerialTerm схемы с точно совпадающим baudrate (свойство — с единицей измерения).

### Функция `build_scenario_from_evidence(evidence: EvidenceBundle | Mapping[str, Any], inventory: Mapping[str, Any], circ_id: str, *, duration_s: float=2.0, tolerance_s: float=0.01, timing_tolerance_s: Optional[float]=None, channels: Optional[list[str]]=None, input_events: Optional[list[dict[str, Any]]]=None, serial_inputs: Optional[list[dict[str, Any]]]=None, required_outputs: Optional[list[str]]=None, capture_from_s: float=0.0) -> tuple[dict[str, Any], dict[str, Any]]`

Собирает и валидирует сценарий; возвращает (scenario, proposal_report).

### Функция `interpret_automation_result(result: Mapping[str, Any]) -> str`

PASS выбранных каналов / FAIL / NOT_VERIFIED по отчёту automation.verify.

### Функция `verify_sketch_pair(runner: str | Path, circuit: str | Path, circ_id: str, mcu: str, original_hex: str | Path, candidate_hex: str | Path, scenario: Mapping[str, Any], output_dir: str | Path, *, verify_fn: Optional[Callable[..., dict[str, Any]]]=None, same_hex_control: bool=True, candidate_stale_reason: str | None=None, proposal: Optional[Mapping[str, Any]]=None) -> dict[str, Any]`

Прогон пары + опциональный same-HEX контроль; всегда возвращает отчёт.

### Функция `_write_report(report: dict[str, Any], output_dir: str | Path) -> dict[str, Any]`

### Функция `register_sketch_verification(registry: Any, report: Mapping[str, Any]) -> Optional[str]`

Регистрирует отчёт и вердикт в реестре артефактов проекта.

### Функция `make_pipeline_verifier(runner: str | Path, circuit: str | Path, circ_id: str, mcu: str, inventory: Mapping[str, Any], output_dir: str | Path, *, duration_s: float=2.0, tolerance_s: float=0.01, timing_tolerance_s: Optional[float]=None, serial_inputs: Optional[list[dict[str, Any]]]=None, required_outputs: Optional[list[str]]=None, verify_fn: Optional[Callable[..., dict[str, Any]]]=None, registry: Any=None) -> Callable[..., dict[str, Any]]`

Адаптер под `PipelineOptions.simulide_verifier(original, candidate, evidence)`.

## `core.emulator.simulide_trace`

> Модуль:
> Offline comparison of explicitly captured digital-pin traces.
>
> This does not drive SimulIDE or attest that a CSV came from its simulation.
> CSV format: time_s,level; rows at transitions or sampled points. First row
> sets the initial level; later repeated levels are ignored.

Константы модуля: `MAX_TRACE_ROWS = 20000`

### Класс `TraceError(ValueError)`

### Функция `read_digital_trace(path: str | Path) -> dict`

### Функция `compare_digital_traces(original: str | Path, reconstructed: str | Path, tolerance_s: float=0.01) -> dict`

Compare levels and transition timestamps, without clock rescaling.

## `core.emulator.simulide_vcd`

> Модуль:
> Bounded, offline digital VCD comparison for arbitrary SimulIDE circuits.
>
> This consumes captured data only. It does NOT start/pause SimulIDE or claim
> that a VCD is authentic, starts at reset, or covers all I/O of a firmware.

Константы модуля: `_MAX_LINES = 400000`, `_MAX_SIGNALS = 128`, `_MAX_EDGES = 200000`, `_UNITS = {'fs': 1e-15, 'ms': 0.001, 'ns': 1e-09, 'ps': 1e-12, 's': 1.0, 'us': 1e-06}`

### Класс `VcdError(ValueError)`

### Функция `read_vcd(path: str | Path) -> dict`

### Функция `compare_vcd(original: str | Path, reconstructed: str | Path, *, tolerance_s: float=0.01, signal_map: dict[str, str] | None=None) -> dict`

Compare observed scalar channels by name (or an explicit name mapping).

## `core.git_tracker`

> Модуль:
> Локальный Git-трекер для артефактов проекта прошивки (ASM, C/C++, analysis_db.json, project.json).
>
> ВАЖНО:
> - Создаёт изолированный репозиторий строго ВНУТРИ папки проекта (`<project>/.git`),
>   не затрагивая внешний git-репозиторий самой IDE (проверяется наличие `<project>/.git`).
> - Каталог `backup/` (оригинал прошивки) и бинарные файлы (`*.hex`, `*.bin`, `*.elf`, `*.o`)
>   исключены через `.gitignore` и запрещены для `commit()` / `restore_file()`.
> - Все команды запускаются списком аргументов с таймаутом и без запуска системной оболочки.

Константы модуля: `_GIT_TIMEOUT_SEC = 20`, `PROJECT_GITIGNORE = '# Оригинал прошивки и бинарные артефакты сборки не хранятся в Git\nbackup/\n…`

### Функция `_win_creation_flags() -> int`

### Класс `GitCommitInfo`

### Класс `ProjectGitTracker`

Обёртка над локальным Git-репозиторием внутри одного проекта прошивки.

#### Метод `__init__(self, project_dir: Union[str, Path], git_binary: Optional[str]=None)`

#### Метод `is_git_installed(cls) -> bool`

#### Метод `is_available(self) -> bool`

#### Метод `is_initialized(self) -> bool`

#### Метод `_validate_rel_path(self, rel_path: str) -> str`

#### Метод `_validate_rev(rev: str) -> str`

#### Метод `_run(self, args: Sequence[str], *, require_init: bool=True) -> subprocess.CompletedProcess[str]`

#### Метод `_ensure_local_identity(self) -> None`

#### Метод `init_repo(self, initial_commit: bool=True) -> Dict[str, Any]`

Инициализирует локальный Git-репозиторий проекта и пишет .gitignore.

#### Метод `status(self) -> Dict[str, Any]`

Возвращает текущие незафиксированные изменения в проекте.

#### Метод `commit(self, message: str, paths: Optional[Sequence[str]]=None) -> Dict[str, Any]`

Сохраняет снимок текстовых артефактов проекта (ASM, C/C++, analysis_db.json).

#### Метод `log(self, limit: int=50, path: Optional[str]=None) -> List[GitCommitInfo]`

#### Метод `diff(self, *, rev_a: Optional[str]=None, rev_b: Optional[str]=None, path: Optional[str]=None) -> str`

Возвращает unified diff (рабочее дерево vs HEAD, или rev_a..rev_b).

#### Метод `show_commit_diff(self, commit_hash: str, path: Optional[str]=None) -> str`

#### Метод `list_commit_files(self, commit_hash: str) -> List[str]`

#### Метод `restore_file(self, commit_hash: str, rel_path: str) -> Path`

Восстанавливает один файл проекта из указанного коммита (кроме backup/).

## `core.hardware_manager`

> Модуль:
> Взаимодействие с AVR-микроконтроллерами и классическими платами Arduino через avrdude:
> - обнаружение COM-портов;
> - сброс 1200 bps (для ATmega32U4 Leonardo/Micro/Pro Micro и Nano Every);
> - чтение Lock- и Fuse-битов (классические AVR и UPDI megaAVR-0);
> - чтение Flash и EEPROM с динамическим таймаутом и безопасной валидацией дампа;
> - запись Flash с проверкой размера и защитой от случайной перезаписи бутлоадера.

Константы модуля: `AVR_PROGRAMMERS = [('arduino', 'arduino (Uno / Nano / Pro Mini / Optiboot)'), ('wiring', 'wirin…`

### Функция `_win_creation_flags() -> int`

### Функция `is_usb_programmer(programmer: str) -> bool`

### Функция `is_bootloader_programmer(programmer: str) -> bool`

### Функция `validate_baudrate(baudrate: int | str) -> int`

Проверяет скорость UART в диапазоне MIN_BAUDRATE..MAX_BAUDRATE (300..1 000 000).

### Функция `compute_transfer_timeout(byte_size: int, baudrate: int=115200, programmer: str='arduino', *, verify: bool=False) -> int`

Рассчитывает безопасный таймаут операции чтения/записи avrdude (30..600 с).

### Функция `_validate_cli_arg(value: str, field_name: str) -> str`

### Функция `_validate_avrdude_file_path(path: Path) -> Path`

Проверяет, что путь не содержит двоеточий внутри имени (кроме диска Windows C:\).

### Функция `check_firmware_bootloader_safety(firmware_path: Union[str, Path], mcu_type: str, *, bootloader_size: int | None=None, programmer: str='arduino', max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES) -> dict[str, Any]`

Проверяет, помещается ли образ во Flash выбранного МК и не перекрывает ли область бутлоадера (для защиты от случайной перезаписи загрузчика).

### Класс `HardwareManager`

#### Метод `__init__(self, avrdude_path: Union[str, Path]='avrdude', avrdude_conf: Union[str, Path, None]=None)`

#### Метод `_base_cmd(self, part: str, programmer: str, port: str, baudrate: int) -> list[str]`

#### Метод `list_serial_ports() -> list[dict]`

Возвращает список доступных COM-портов с описанием.

#### Метод `trigger_1200bps_touch(cls, port: str, *, wait_timeout: float=8.0, poll_interval: float=0.2, port_lister: Callable[[], list[str]] | None=None) -> dict[str, Any]`

Выполняет «1200-bps touch» (открытие/закрытие порта на 1200 бод с DTR=False) для перевода плат ATmega32U4 (Leonardo/Micro/Pro Micro) и Nano Every в бутлоадер. Возвращает dict с `port` (возможно, новым именем COM-порта) и `switched: bool`.

#### Метод `_resolve_target_port(self, port: str, programmer: str, touch_1200_bps: bool, resolved_port: str | None) -> tuple[str, list[str], str | None]`

#### Метод `read_mcu_security_and_fuses(self, port: str, mcu_type: str='atmega328p', programmer: str='arduino', baudrate: int=115200, include_fuses: bool=False, *, touch_1200_bps: bool=False, resolved_port: str | None=None) -> dict`

Считывает Lock-биты (и опционально Fuse-биты) без чтения Flash. Поддерживает классические AVR (`lfuse`/`hfuse`/`efuse`, без `efuse` у ATmega8) и megaAVR-0 / UPDI (`fuse0..fuse8`, `LOCKBIT=0xC5`).

#### Метод `dump_flash(self, port: str, output_path: Union[str, Path], mcu_type: str='atmega328p', programmer: str='arduino', baudrate: int=115200, *, touch_1200_bps: bool=False, resolved_port: str | None=None, skip_validation: bool=False) -> dict`

Вычитывает Flash-память МК в .hex файл и проверяет её валидность.

#### Метод `dump_eeprom(self, port: str, output_path: Union[str, Path], mcu_type: str='atmega328p', programmer: str='arduino', baudrate: int=115200, *, touch_1200_bps: bool=False, resolved_port: str | None=None) -> dict[str, Any]`

Вычитывает EEPROM-память AVR в Intel HEX (чистая EEPROM 0xFF считается валидной).

#### Метод `flash_firmware(self, port: str, firmware_path: Union[str, Path], mcu_type: str='atmega328p', programmer: str='arduino', baudrate: int=115200, *, verify: bool=True, disable_auto_erase: bool | None=None, bootloader_size: int | None=None, allow_bootloader_overwrite: bool=False, touch_1200_bps: bool=False, resolved_port: str | None=None) -> dict[str, Any]`

Записывает `.hex` или `.bin` во Flash AVR-микроконтроллера через avrdude. Проверяет размер и защищает область бутлоадера от случайной перезаписи.

#### Метод `_validate_dump(hex_path: Union[str, Path], max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES, min_non_empty_bytes: int=32) -> dict`

Проверяет дамп на целостность Intel HEX, защиту от OOM на разреженных файлах и отсутствие полностью стёртой/обнулённой памяти (0xFF / 0x00).

## `core.hex_utils`

> Модуль:
> Безопасная загрузка и проверка файлов прошивок (Intel HEX и сырых BIN).
>
> Предотвращает исчерпание памяти (OOM/DoS) на разреженных Intel HEX файлах
> (например, с разрывом адресов от 0x00000000 до 0x7FFFFFFF) за счёт проверки
> размера файла и диапазона сегментов до материализации плоского буфера.

### Класс `FirmwareImage`

Каноническое представление образа прошивки.

### Функция `is_hex_path(path: Union[str, Path]) -> bool`

Возвращает True, если расширение файла соответствует Intel HEX.

### Функция `check_file_size(path: Path, max_file_bytes: int=DEFAULT_MAX_FILE_BYTES) -> int`

Проверяет существование обычного файла и его размер.

### Функция `load_intel_hex(path: Union[str, Path], max_file_bytes: int=DEFAULT_MAX_FILE_BYTES, max_span_bytes: Optional[int]=None, max_populated_bytes: int=DEFAULT_MAX_POPULATED_BYTES) -> Tuple['IntelHex', List[Tuple[int, int]]]`

Загружает Intel HEX с проверкой лимитов размера файла, числа байт и (опционально) адресного диапазона ДО материализации плоского буфера.

### Функция `hex_to_flat_bytes(path: Union[str, Path], max_file_bytes: int=DEFAULT_MAX_FILE_BYTES, max_span_bytes: int=DEFAULT_MAX_SPAN_BYTES, padding: int=255) -> Tuple[bytes, int, List[Tuple[int, int]]]`

Конвертирует Intel HEX в плоский массив байт, начиная с minaddr (segments[0][0]), безопасно проверяя лимит адресного разрыва. Возвращает: (flat_bytes, base_addr, segments).

### Функция `load_firmware_image(source: Union[str, Path, bytes, bytearray], max_file_bytes: int=DEFAULT_MAX_FILE_BYTES, max_span_bytes: Optional[int]=DEFAULT_MAX_SPAN_BYTES, max_populated_bytes: int=DEFAULT_MAX_POPULATED_BYTES) -> FirmwareImage`

Загружает образ прошивки из .hex/.ihx/.ihex, сырого .bin или bytes. Для HEX возвращает разреженную карту addr -> byte без аллокации пустых дыр.

### Функция `canonical_image_sha256(image: FirmwareImage) -> str`

Вычисляет канонический SHA-256 (в нижнем регистре) по декодированным байтам. Для плоского бинарника или непрерывного HEX с адреса 0x0000 совпадает с SHA-256 соответствующего .bin файла. Для разреженного/смещённого HEX кодирует сегменты.

## `core.host_runner`

> Модуль:
> Хост-запуск сгенерированного варианта кода (IDE: кнопка «Run»).
>
> Вариант собирается хост-g++ со стаб-заголовками DREAD (`_stub_headers`,
> режим for_run: PROGMEM читает из `__host_flash`, SFR — обычные переменные,
> Arduino API — заглушки) и исполняется с таймаутом:
>
> - скетч с `setup()`/`loop()` — харнесс вызывает setup() и loop()
>   `loop_calls` раз (режим `sketch`); бесконечный `for(;;)` внутри loop()
>   честно завершается по таймауту (`timed_out=True`), а не «успехом»;
> - файл со своим `int main()` — собирается и запускается как есть
>   (режим `own_main`);
> - трековые .cpp/.c без точки входа — линковочный smoke: компиляция +
>   сборка с пустым main (режим `link_smoke`): доказывает только то, что
>   вариант собирается и линкуется на хосте; в отчёте это названо прямо.
>
> Замеряются: факт компиляции, код возврата, stdout/stderr (хвосты),
> стенное время и пиковый RSS дочернего процесса (Linux). Это не эмуляция
> AVR и не доказательство эквивалентности — для этого есть DREAD-2 и
> `avr_executor`; здесь — быстрый «запусти и посмотри».

Константы модуля: `_MAX_TIMEOUT_S = 120.0`, `_TAIL = 8000`

### Функция `_run_with_rusage(argv: list[str], *, timeout_s: float)`

Запуск с точным пиковым RSS именно этого ребёнка (wait4 rusage).

### Функция `_host_compiler_candidates() -> list[Path]`

Стандартные места установки MinGW-w64/MSYS2/Git вне PATH.

### Функция `find_host_compiler() -> Optional[str]`

Хост-компилятор для запуска вариантов на этом компьютере.

### Функция `detect_mode(source_text: str) -> str`

Режим хост-запуска по содержимому варианта.

### Функция `run_variant_host(source_text: str, *, timeout_s: float=5.0, loop_calls: int=1) -> dict[str, Any]`

Собрать и запустить вариант на хосте; результат — dict-метрики.

## `core.i18n`

Константы модуля: `TRANSLATIONS = {'en': {'about_version': 'Version: {version}', 'act_asm_skeleton': 'ASM Skele…`

### Функция `tr(key: str) -> str`

## `core.log_setup`

> Модуль:
> Файловый журнал приложения (logging + ротация).
>
> До P1 ошибки были видны только в диалогах и статус-баре: воспроизвести
> падение пользователя постфактум было нечем. Настройка идемпотентна:
> первый вызов создаёт RotatingFileHandler в `logs/mcu_ide.log` (рядом с
> корнем проекта — каталог в .gitignore), повторные только обновляют
> уровень корневого логгера.

Константы модуля: `_CONFIGURED_PATH = None`

### Функция `_resolve_level(level: object) -> int`

### Функция `setup_logging(log_path: Union[str, Path, None]=None, *, level: object='INFO', max_bytes: int=1000000, backups: int=3) -> Path`

Настроить корневой логгер на файл с ротацией; вернуть путь лога.

### Функция `get_log_path() -> Path`

Путь активного (или будущего по умолчанию) файла лога.

## `core.mcu_profiles`

> Модуль:
> Профили микроконтроллеров, пресеты классических плат Arduino (AVR) и
> автомобильных/промышленных ЭБУ, а также единый диапазон скоростей UART (baudrate).
>
> Сохраняет полную обратную совместимость ключей для ATmega328P и добавляет
> метаданные для многоархитектурных бэкендов (ARM Cortex-M, RISC-V, TriCore, PowerPC).

Константы модуля: `MIN_BAUDRATE = 300`, `MAX_BAUDRATE = 1000000`, `STANDARD_BAUDRATES = (300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 31250, 38400, 57600, …`, `ATMEGA328P_VECTORS = {0: 'RESET', 100: 'SPM_READY', 12: 'PCINT0', 16: 'PCINT1', 20: 'PCINT2', 24: …`, `ATMEGA8_VECTORS = {0: 'RESET', 10: 'TIMER1_CAPT', 12: 'TIMER1_COMPA', 14: 'TIMER1_COMPB', 16: '…`, `ATMEGA32U4_VECTORS = {0: 'RESET', 100: 'USART1_RX', 104: 'USART1_UDRE', 108: 'USART1_TX', 112: 'AN…`, `ATMEGA2560_VECTORS = {0: 'RESET', 100: 'USART0_RX', 104: 'USART0_UDRE', 108: 'USART0_TX', 112: 'AN…`, `ATMEGA4809_VECTORS = {0: 'RESET', 100: 'TCB2_INT', 104: 'USART1_RXC', 108: 'USART1_DRE', 112: 'USA…`, `ATTINY85_VECTORS = {0: 'RESET', 10: 'TIMER0_OVF', 12: 'EE_RDY', 14: 'ANA_COMP', 16: 'ADC', 18: '…`, `CORTEX_M_CORE_VECTORS = {0: 'Initial_SP', 12: 'HardFault_Handler', 16: 'MemManage_Handler', 20: 'BusF…`, `_BLB_MODE_MAP = {0: (3, 'SPM write & cross-section LPM prohibited'), 1: (4, 'Cross-section LP…`, `ARDUINO_BOARD_PRESETS = {'attiny85_16mhz': {'baudrate': 19200, 'bootloader_size': 0, 'disable_auto_er…`

### Функция `parse_avr_lock_bits(lock_byte: int) -> dict`

Декодирует байт Lock-битов классических AVR (ATmega328P datasheet, разд. 27.1): - биты 1:0 (LB2:LB1): общая защита Flash/EEPROM (0b01 — зарезервировано); - биты 3:2 (BLB02:BLB01): защита секции приложения; - биты 5:4 (BLB12:BLB11): защита секции бутлоадера.

### Функция `parse_updi_lock_bits(lock_byte: int) -> dict`

Декодирует LOCKBIT для megaAVR-0 (ATmega4809 и др.): 0xC5 (0b11000101) — ключ «разблокировано» (RWLOCK); любое другое значение — LOCKED.

### Функция `get_mcu_profile(mcu_type: str) -> Optional[Dict[str, Any]]`

### Функция `list_mcu_profiles(architecture: Optional[str]=None) -> List[Dict[str, Any]]`

### Функция `get_mcu_architectures() -> List[str]`

### Функция `get_board_preset(board_id: Optional[str]) -> Optional[Dict[str, Any]]`

### Функция `list_board_presets(mcu_type: Optional[str]=None) -> List[Dict[str, Any]]`

### Функция `board_fqbn(board_id: Optional[str]) -> Optional[str]`

FQBN пресета для arduino-cli; None — ядро/плата не покрыта (см. boards.txt ядра).

### Функция `boards_with_fqbn() -> list[tuple[str, str, str]]`

(board_id, имя, FQBN) пресетов, для которых известен FQBN arduino-cli.

### Функция `suggest_board_id_for_mcu(mcu_type: Optional[str]) -> Optional[str]`

Первый пресет с FQBN под данный MCU (подсказка диалога выбора платы).

## `core.pipeline`

> Модуль:
> Последовательный конвейер реконструкции.
>
> Один вызов проходит этапы в фиксированном порядке и пишет отчёт, где у
> каждого этапа свой вердикт, а не один общий «успех»:
>
>     ir_build → pin_analysis → evidence → generate → build_sketch → verify
>
> Fail-closed дисциплина:
> - ошибка разбора IR останавливает конвейер (дальше честно нечего делать);
> - отсутствие arduino-cli/ядра — `NOT_VERIFIED` с подсказкой доктора, а не
>   выдуманный HEX;
> - без явного SimulIDE-верификатора этап `verify` — `NOT_VERIFIED`:
>   совпадение выбранных каналов не доказывается тем, что файлы существуют;
> - каждый артефакт этапа регистрируется в `ArtifactRegistry`, поэтому
>   правка ASM/скетча позже сделает зависимые вердикты `STALE`.
>
> Qt-независимый: один и тот же конвейер гоняют GUI и headless
> `tools/reconstruct.py`.

Константы модуля: `PIPELINE_GENERATOR = 'reconstruction_pipeline'`, `PIPELINE_GENERATOR_VERSION = '1'`, `STAGE_OK = 'ok'`, `STAGE_FAILED = 'failed'`, `STAGE_NOT_VERIFIED = 'not_verified'`, `STAGE_SKIPPED = 'skipped'`

### Функция `_readable(text: str) -> str`

Читаемая презентация C++-текста на границе записи файла.

### Класс `StageResult`

#### Метод `to_dict(self) -> dict[str, Any]`

### Класс `PipelineOptions`

### Класс `PipelineReport`

#### Метод `to_dict(self) -> dict[str, Any]`

#### Метод `render_text(self) -> str`

### Класс `ReconstructionPipeline`

Последовательные этапы от ASM до проверяемого кандидата.

#### Метод `__init__(self, raw_asm: str, *, mcu_type: str, f_cpu: int, project_dir: str | Path | None=None, registry: ArtifactRegistry | None=None, arduino_compiler: Any=None, options: PipelineOptions | None=None, progress_cb: Optional[Callable[[str], None]]=None)`

#### Метод `_stage(self, stage: str, status: str, verdict: str, detail: str='', artifact_id: str='', started: float=0.0) -> StageResult`

#### Метод `_inputs(self) -> dict[str, str]`

#### Метод `_overall(self) -> str`

#### Метод `run(self) -> PipelineReport`

#### Метод `_finish(self) -> None`

## `core.profiler`

> Модуль:
> Профилирование прошивки и вариантов сборки (IDE: «Профиль»).
>
> Три слоя метрик, каждый со своей честностью:
>
> - статическая (`profile_program`): счётчики по IR — функции, инструкции,
>   оценка размера flash по размерам инструкций, векторы/ISR, функции
>   с косвенными переходами;
> - динамическая (`profile_execution`): ограниченный прогон reset-кода на
>   `avr_executor` (не циклоаккуратный, только шаги инструкций): горячие
>   функции/инструкции, обращения к data-space. Неподдержанная инструкция
>   останавливает прогон с явной причиной — пропуск не моделируется;
> - сборочная (`summarize_builds`): flash/SRAM/время/диагностики из
>   результатов сборки вариантов (`variant_build`) и хост-запуска
>   (`host_runner`): RSS и стенное время — только хост-метрики, не AVR.
>
> Qt-независимый модуль.

### Функция `_insn_size(record: Any) -> int`

### Функция `profile_program(program: Any) -> dict[str, Any]`

Статические метрики программы по IR.

### Функция `profile_execution(program: Any, *, max_steps: int=20000, start_pc: Optional[int]=None) -> dict[str, Any]`

Ограниченный динамический прогон с reset на avr_executor.

### Функция `summarize_builds(build_report: Optional[dict[str, Any]]=None, run_result: Optional[dict[str, Any]]=None) -> dict[str, Any]`

Компактные строки по вариантам из отчётов сборки/запуска.

### Функция `full_profile(program: Any, *, build_report: Optional[dict[str, Any]]=None, run_result: Optional[dict[str, Any]]=None, max_steps: int=20000, with_execution: bool=True) -> dict[str, Any]`

Полный профиль: статика IR + (опц.) динамический прогон + сборки.

## `core.project_manager`

### Функция `validate_project_name(project_name: str) -> str`

Проверяет имя проекта на path traversal и недопустимые символы ОС.

### Функция `migrate_legacy_sketch_dirs(src_dir: Path) -> list[Path]`

Плоская структура reconstructed_src: файлы из старых вложенных каталогов sketch/<имя>/ поднимаются прямо в reconstructed_src.

### Класс `ProjectManager`

#### Метод `__init__(self, workspace_dir: str | Path)`

#### Метод `_bind_project_dir(self, project_dir: Path) -> None`

#### Метод `ensure_temp_dir(self) -> Path`

Локальный временный каталог проекта: все временные данные проекта живут в <проект>/.tmp (без проекта — <workspace>/.tmp), а не в системном %TEMP%. Каталог создаётся при необходимости.

#### Метод `notes_file(self) -> Path | None`

Файл заметок проекта (notes.md в корне проекта).

#### Метод `strings_file(self) -> Path | None`

Файл строк прошивки (strings.txt в корне проекта).

#### Метод `_ensure_artifact_dirs(self) -> None`

Каталоги артефактов и заготовка notes.md (не затирает существующие).

#### Метод `_ensure_within_workspace(self, candidate: Path) -> Path`

#### Метод `create_project(self, project_name: str, target_mcu: str='atmega328p', overwrite: bool=False, *, board_id: str | None=None, f_cpu: int | None=None) -> Path`

Создаёт структуру нового проекта реверс-инжиниринга.

#### Метод `open_project(self, project_dir: str | Path) -> dict[str, Any]`

Открывает существующий проект по пути к его каталогу.

#### Метод `save_original_firmware(self, source_file_path: str | Path) -> tuple[Path, str]`

Копирует исходную прошивку в /backup, считает SHA-256 (нижний регистр) и ставит на файл статус Read-Only на уровне операционной системы.

#### Метод `get_original_firmware_path(self) -> Path | None`

Возвращает путь к защищённому оригиналу прошивки из project.json.

#### Метод `save_eeprom_dump(self, source_file_path: str | Path, filename: str='original_eeprom.hex') -> tuple[Path, str]`

Сохраняет дамп EEPROM в backup/ с SHA-256 и Read-Only (как защищённую копию).

#### Метод `get_eeprom_path(self) -> Path | None`

#### Метод `update_board_settings(self, *, mcu_type: str | None=None, board_id: str | None=None, f_cpu: int | None=None, clear_board: bool=False) -> dict[str, Any]`

#### Метод `get_metadata(self) -> dict[str, Any]`

Возвращает текущие метаданные проекта.

#### Метод `update_verification_status(self, asm_bit_exact: bool | None=None, io_behavioral: bool | None=None) -> dict[str, Any]`

Обновляет статусы верификации в project.json.

#### Метод `save_disasm(self, asm_text: str, filename: str='firmware.asm') -> Path`

Сохраняет отредактированный ассемблерный листинг в каталог disasm.

#### Метод `save_reconstructed_cpp(self, cpp_code: str, filename: str='reconstructed.cpp') -> Path`

Сохраняет реконструированный C++ код в каталог reconstructed_src.

#### Метод `save_ai_annotations(self, annotations: Any, filename: str='ai_annotations.json') -> Path`

Сохраняет результаты AI-анализа в каталог disasm.

#### Метод `get_analysis_db_path(self) -> Path | None`

Возвращает путь к файлу постоянной базы анализа disasm/analysis_db.json.

#### Метод `load_analysis_db(self, default_mcu: str='atmega328p', default_arch: str='avr')`

Загружает AnalysisDB проекта или создаёт новую пустую БД.

#### Метод `save_analysis_db(self, db: Any) -> Path`

Атомарно сохраняет AnalysisDB в каталог disasm проекта.

#### Метод `get_sketch_dir(self, project_name: str | None=None) -> Path | None`

Каталог скетча — сам reconstructed_src: плоская структура, вложенных папок внутри нет (имя скетча — только имя главного .ino).

#### Метод `save_sketch(self, sketch_name: str, ino_code: str, native_cpp: str | None=None, evidence: Any=None) -> Path`

Сохраняет `.ino` (+native.cpp/evidence.json) плоско в reconstructed_src.

#### Метод `get_artifact_registry_path(self) -> Path | None`

Путь к `artifacts.json` проекта (реестр реформы R1).

#### Метод `get_verification_dir(self) -> Path | None`

#### Метод `_calculate_sha256(file_path: Path) -> str`

#### Метод `_set_read_only(file_path: Path) -> None`

Кроссплатформенная установка флага Read-Only.

#### Метод `_read_metadata(self) -> dict[str, Any]`

#### Метод `_write_metadata(self, data: dict[str, Any]) -> None`

#### Метод `_atomic_write_json(target: Path, data: Any) -> None`

## `core.system_monitor`

> Модуль:
> Системный монитор: снимки и история состояния отладочной сессии.
>
> Монитор не симулирует железо — он показывает то, что реально знает
> хост-исполнитель: PC, функцию, регистры, SREG по флагам, SP, глубину
> стека, покрытие и (если заданы адреса) байты памяти/SFR data-space.
> Каждый снимок индексируется номером шага сессии, поэтому diff между
> снимками — это «что изменилось за N инструкций», а не обещание тайминга.

### Класс `MonitorSnapshot`

#### Метод `to_dict(self) -> dict[str, Any]`

### Класс `SystemMonitor`

История снимков поверх `AvrDebugger`.

#### Метод `__init__(self, debugger: AvrDebugger, *, watch_memory: tuple[int, ...]=())`

#### Метод `snapshot(self, *, data: dict[str, Any] | None=None) -> MonitorSnapshot`

#### Метод `latest(self) -> MonitorSnapshot | None`

#### Метод `diff(self, older: MonitorSnapshot, newer: MonitorSnapshot) -> dict[str, Any]`

Изменения между двумя снимками (регистры, флаги, память, PC/SP).

#### Метод `diff_latest(self) -> dict[str, Any] | None`

#### Метод `render_text(self, snapshot: MonitorSnapshot | None=None) -> str`

#### Метод `subscribe_step(self) -> MonitorSnapshot`

Один шаг отладчика + снимок монитора (удобно GUI-кнопке Step).

## `core.terminal`

## `core.terminal.serial_transport`

> Модуль:
> Чистый (без Qt) транспорт UART поверх PySerial.
>
> Выделен из прежнего `core/terminal/serial_client.py`: Qt-обёртка
> (QObject/QThread, сигналы) живёт в `gui/widgets/serial_client.py`, а здесь —
> только конфигурация порта, открытие/закрытие, запись и цикл чтения чанками.
> Модуль импортируется без PySide6: транспорт тестируется headless.

### Класс `SerialUnavailable(RuntimeError)`

Библиотека pyserial не установлена.

### Класс `SerialConfig`

Конфигурация подключения к COM-порту.

### Функция `list_available_ports() -> List[str]`

Список доступных COM / tty портов ([] при отсутствии pyserial).

### Функция `open_serial(config: SerialConfig)`

Открыть порт по конфигурации; SerialUnavailable без pyserial.

### Функция `close_quietly(ser) -> None`

Закрыть порт, не поднимая исключений (уже закрыт/None — нормально).

### Функция `write_bytes(ser, payload: bytes) -> None`

Записать байты и сбросить буфер; ошибки пробрасываются.

### Функция `read_chunks(ser, stop: threading.Event) -> Iterator[bytes]`

Генератор чанков из порта до установки `stop` или закрытия порта.

## `core.toolchain_finder`

> Модуль:
> Модуль автообнаружения кросс-компиляторов и утилит AVR Toolchain (avr-gcc, avr-as, avr-objdump, avrdude, simavr).
> Ищет утилиты в системном PATH, каталогах Arduino15 (Windows/Linux/macOS), PlatformIO, WinAVR
> и пользовательских путях. Дополнительно находит установку Arduino IDE 2.x (реестр Windows,
> стандартные каталоги ОС, ARDUINO_IDE_DIR): встроенный arduino-cli из её ресурсов и каталог
> данных Arduino15, куда Boards Manager ставит avr-gcc/avrdude. Результаты кэшируются в памяти.

Константы модуля: `_TOOLS_CACHE = {}`, `_IDE_DISCOVERY_CACHE = {}`

### Класс `ToolchainPaths`

Пути к обнаруженным бинарникам AVR Toolchain.

#### Метод `is_avr_complete(self) -> bool`

Проверка наличия минимального набора для дизассемблирования и сборки.

### Функция `_normalize_opt_path(value: Optional[Union[str, Path]]) -> str`

### Функция `_is_executable_file(path: Path) -> bool`

### Функция `_dedupe_dirs(dirs: List[Path]) -> List[Path]`

### Функция `_platform_key(platform: Optional[str]=None) -> str`

### Функция `_natural_key(path: Union[str, Path]) -> Tuple[object, ...]`

Ключ сортировки версий: arduino10 > arduino9, а не наоборот (лексикографически).

### Функция `_ide_root_candidates(platform: Optional[str]=None, env: Optional[Mapping[str, str]]=None, home: Optional[Path]=None) -> List[Path]`

Кандидаты корней установки Arduino IDE 2.x (без проверки существования).

### Функция `_arduino15_candidates(platform: Optional[str]=None, env: Optional[Mapping[str, str]]=None, home: Optional[Path]=None) -> List[Path]`

Кандидаты каталога данных Arduino15 (куда Boards Manager ставит тулчейны).

### Функция `_bundled_cli_relpaths(platform: Optional[str]=None) -> List[Path]`

Относительные пути встроенного arduino-cli внутри установки IDE 2.x.

### Функция `_find_bundled_arduino_cli(roots: Sequence[Path], platform: Optional[str]=None) -> Optional[Path]`

arduino-cli из ресурсов установки Arduino IDE (если IDE установлена).

### Функция `_ide_root_from_bundled_cli(cli_path: Union[str, Path], platform: Optional[str]=None) -> Optional[Path]`

Корень установки Arduino IDE 2.x по пути встроенного arduino-cli.

### Функция `_windows_registry_ide_roots() -> List[Path]`

InstallLocation/DisplayIcon установки «Arduino IDE» из реестра Windows.

### Функция `_discover_ide_roots() -> List[Path]`

Существующие корни установки Arduino IDE: реестр (Windows) + стандарты ОС.

### Функция `_discover_arduino15_roots(ide_roots: Optional[List[Path]]=None) -> List[Path]`

Существующие каталоги Arduino15 + portable-каталог установки IDE.

### Функция `discover_arduino15_roots() -> List[Path]`

Обнаруженные корни Arduino15 — публичный доступ для поиска библиотек (каталоги `<root>/libraries`) вне toolchain_finder.

### Функция `_get_extra_search_dirs(custom_bin_dir: Optional[Union[str, Path]]=None) -> List[Path]`

Формирует дедуплицированный список каталогов поиска (Arduino15, PlatformIO, WinAVR).

### Функция `_binary_filename(tool_name: str) -> str`

### Функция `_resolve_custom_executable(tool_name: str, custom_path: Optional[Union[str, Path]]) -> Optional[Path]`

Разрешает явный путь к бинарнику или каталогу, содержащему бинарник.

### Функция `_find_tool_in_dirs(tool_name: str, custom_bin_dir: Optional[Union[str, Path]], extra_dirs: List[Path]) -> Optional[Path]`

### Функция `find_tool(tool_name: str, custom_bin_dir: Optional[Union[str, Path]]=None) -> Optional[Path]`

Ищет конкретную утилиту по имени (например, 'avr-gcc', 'avrdude').

### Класс `ToolchainFinder`

Инструмент поиска и кэширования исполняемых файлов компиляторов и прошивальщиков.

#### Метод `clear_cache(cls) -> None`

Сбрасывает кэш обнаруженных утилит.

#### Метод `find_tool(cls, tool_name: str, custom_bin_dir: Optional[Union[str, Path]]=None) -> Optional[Path]`

#### Метод `find_all_tools(cls, custom_bin_dir: Optional[Union[str, Path]]=None, custom_avrdude_path: Optional[Union[str, Path]]=None, custom_simavr_path: Optional[Union[str, Path]]=None, custom_arduino_cli_path: Optional[Union[str, Path]]=None, force_refresh: bool=False) -> ToolchainPaths`

Ищет все доступные утилиты AVR в системе (с кэшированием и единым обходом каталогов).

### Функция `check_avr_toolchain(custom_bin_dir: Optional[Union[str, Path]]=None, custom_avrdude_path: Optional[Union[str, Path]]=None, custom_simavr_path: Optional[Union[str, Path]]=None, custom_arduino_cli_path: Optional[Union[str, Path]]=None, force_refresh: bool=False) -> ToolchainPaths`

### Функция `find_avr_toolchain(custom_bin_dir: Optional[Union[str, Path]]=None, custom_avrdude_path: Optional[Union[str, Path]]=None, custom_simavr_path: Optional[Union[str, Path]]=None, custom_arduino_cli_path: Optional[Union[str, Path]]=None, force_refresh: bool=False) -> ToolchainPaths`

## `core.variant_build`

> Модуль:
> Сборка всех сгенерированных вариантов кода в HEX (IDE: «Собрать все варианты»).
>
> Варианты каталога скетча проекта:
> - cpp-треки (`strict.cpp`, `heuristic.cpp`, `merged.cpp`, `c_skeleton.c`) —
>   собираются напрямую avr-g++ через `CppCompiler` в `build/<variant>.hex`
>   (манифест `<hex>.build.json` пишется рядом автоматически);
> - готовый скетч (`<project>.ino` в том же каталоге) — собирается
>   arduino-cli через `ArduinoCliCompiler` в `build/sketch_ready/`.
>
> `pseudo.c` в сборку осознанно не входит: это вид для чтения
> («НЕ собирать и НЕ прошивать» в его собственной шапке); в отчёт попадает
> явной пометкой, а не молча.
>
> Отсутствие тулчейна — честный результат стадии `tools` по каждому
> варианту (fail-closed, без выдуманных HEX и PASS). Qt-независимый модуль:
> его гоняют GUI-воркер и конвейер реконструкции.

Константы модуля: `CPP_VARIANT_FILES = (('strict', 'strict.cpp'), ('heuristic', 'heuristic.cpp'), ('merged', 'merged…`, `SKETCH_VARIANT = 'sketch_ready'`, `PSEUDO_NOTE = 'pseudo.c не собирается: псевдо-C — вид для чтения («НЕ собирать и НЕ прошива…`

### Класс `VariantSource`

### Функция `discover_variants(sketch_dir: str | Path) -> list[VariantSource]`

Варианты, фактически присутствующие в каталоге скетча проекта.

### Функция `_base_result(source: VariantSource, started: float) -> dict[str, Any]`

### Функция `_finish(result: dict[str, Any]) -> dict[str, Any]`

### Функция `build_variant_cpp(source: VariantSource, out_hex: str | Path, *, cpp_compiler: Any, mcu_type: str='atmega328p', f_cpu: Optional[int]=None, temp_root: Any=None) -> dict[str, Any]`

Один cpp/c-вариант → HEX через CppCompiler (avr-g++ + avr-objcopy).

### Функция `build_variant_sketch(source_dir: Path, out_dir: str | Path, *, arduino_compiler: Any, fqbn: str='', board_id: str='', original_sha256: Optional[str]=None, timeout: int=180) -> dict[str, Any]`

Готовый .ino-скетч → HEX через arduino-cli.

### Функция `build_all_variants(sketch_dir: str | Path, build_dir: str | Path, *, cpp_compiler: Any=None, arduino_compiler: Any=None, mcu_type: str='atmega328p', f_cpu: Optional[int]=None, board_id: str='', fqbn: str='', original_sha256: Optional[str]=None, temp_root: Any=None, variants: Optional[list[VariantSource]]=None) -> dict[str, Any]`

Собрать все обнаруженные варианты каталога скетча в HEX.

## `core.verification`

## `core.verification.block_smt`

> Модуль:
> SMT-эквивалентность базовых блоков (антициркулярность).
>
> Схема пилота: ASM-сторона блока кодируется в Z3 *здесь*, из ISA-таблиц
> (независимо от кодогенератора лифтера; кросс-проверка с
> `core.analysis.avr_semantics` — в тестах). Кандидатная сторона — не
> переизобретение семантики, а разбор ровно тех строк C++, что породил
> лифтер (сайдкар `NativeLiftResult.sidecar`): присваивания над версионными
> переменными интерпретируются символьно. Совпадение выходов (регистры +
> флаг C) для всех символьных входов — PROVEN; контрпример — REFUTED с
> моделью входов; таймаут/неподдержанная форма/нет Z3 — UNKNOWN (никогда PASS).
>
> Проверяются только выходы: записываемые регистры и флаг C (остальные
> флаги лифтер не моделирует — честно указано в preconditions отчёта).
> CBMC-сторона: C-харнессы блоков генерируются всегда (кандидат — те же
> строки сайдкара, ожидание — независимая C-модель ASM), запускаются при
> наличии бинаря `cbmc`; без бинаря статус UNKNOWN с причиной, никогда PASS.

Константы модуля: `_CARRY_REG = 32`, `STATUS_PROVEN = 'SMT_PROVEN'`, `STATUS_REFUTED = 'SMT_REFUTED'`, `STATUS_UNKNOWN = 'UNKNOWN'`, `_CAST_TYPES = {'int16_t': ('s', 16), 'int8_t': ('s', 8), 'uint16_t': ('u', 16), 'uint8_t': …`

### Класс `BlockResult`

#### Метод `as_dict(self) -> dict[str, Any]`

### Класс `BlockEquivalenceReport`

#### Метод `counts(self) -> dict[str, int]`

#### Метод `as_dict(self) -> dict[str, Any]`

### Функция `smt_available() -> bool`

### Функция `cbmc_status() -> dict[str, Any]`

Зонд CBMC: бинарь может отсутствовать, харнессы блоков генерируются всегда (см. generate_cbmc_harness), запускаются — только при наличии.

### Функция `_reg(token: str) -> Optional[int]`

### Функция `_imm(token: str) -> Optional[int]`

### Функция `_u8(z3mod: Any, value: int) -> Any`

### Функция `_asm_step(mnemonic: str, ops: list[str], regs: dict[int, Any], carry: Any, z3mod: Any) -> tuple[dict[int, Any], Any]`

Один шаг ASM в Z3: (новые значения записанных регистров, новый C).

### Класс `_ParseError(Exception)`

### Функция `_tokenize(expr: str) -> list[tuple[str, str]]`

### Класс `_ExprParser`

Рекурсивный спуск по C-приоритетам; все значения — BitVec(16).

#### Метод `__init__(self, tokens, env, z3mod, make_input)`

#### Метод `peek(self, ahead: int=0) -> tuple[str, str]`

#### Метод `next(self) -> tuple[str, str]`

#### Метод `expect(self, value: str) -> None`

#### Метод `parse(self) -> Any`

#### Метод `_level(self, sub, ops)`

#### Метод `parse_or(self)`

#### Метод `parse_and(self)`

#### Метод `parse_bitor(self)`

#### Метод `parse_bitxor(self)`

#### Метод `parse_bitand(self)`

#### Метод `parse_eq(self)`

#### Метод `parse_rel(self)`

#### Метод `parse_shift(self)`

#### Метод `parse_add(self)`

#### Метод `parse_mul(self)`

#### Метод `parse_unary(self) -> Any`

#### Метод `parse_primary(self) -> Any`

#### Метод `_apply(self, op: str, a: Any, b: Any) -> Any`

### Функция `_var_to_asm_input(name: str) -> Optional[tuple[str, int]]`

Имя версионной переменной -> ('reg', N) / ('carry', 32) / None.

### Функция `_def_use(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]`

Локальная def/use таблица пилота (регистры + 32 = флаг C).

### Функция `_operands_of(rec: dict[str, Any]) -> list[str]`

### Функция `_block_qualifies(rec: dict[str, Any]) -> bool`

### Функция `_internal_targets(records: list[dict[str, Any]], program: Any=None, entry: Optional[int]=None) -> set[int]`

Адреса-метки внутри функции (цели ветвлений из её же инструкций).

### Функция `_reads_join_var(rec: dict[str, Any]) -> bool`

Читает ли инструкция join-переменную (копии на рёбрах в сайдкаре нет).

### Функция `_segment_blocks(sidecar: dict[int, list[dict[str, Any]]], program: Any=None) -> list[tuple[int, list[dict[str, Any]]]]`

### Функция `_check_block(entry: int, records: list[dict[str, Any]], timeout_ms: int) -> BlockResult`

### Функция `_c_asm_statements(records: list[dict[str, Any]]) -> list[str]`

C-модель ASM-блока (переменные a_rN/a_C, временные _w/_c/_sw).

### Функция `_block_io_maps(records: list[dict[str, Any]])`

(live-in регистры, читается ли C, последние определения, посл. определение C).

### Функция `generate_cbmc_harness(entry: int, records: list[dict[str, Any]]) -> str`

C-харнесс блока: кандидатные строки сайдкара + C-модель ASM + assert'ы.

### Функция `run_cbmc_blocks(sidecar: dict[int, list[dict[str, Any]]], program: Any=None, *, timeout_s: int=30) -> dict[str, Any]`

CBMC по блокам: нет бинаря — UNKNOWN с подсчитанными харнессами.

### Функция `check_blocks(sidecar: dict[int, list[dict[str, Any]]], *, timeout_ms: int=5000, program: Any=None, run_cbmc: bool=True) -> BlockEquivalenceReport`

Эквивалентность блоков по сайдкару строгого лифтинга.

## `core.verification.dread`

> Модуль:
> DREAD как конвейер поверх двух треков (строгий + эвристический).
>
> DREAD-1 «Поэтапная замена»: тела функций по одной подставляются из строгого
> трека в эвристическую программу; замена проходит только если (а) SMT-блоки
> тела не опровергнуты, (б) тело не содержит TODO(native), (в) хост-синтаксис
> компиляции после замены цел — иначе откат именно этого тела.
> DREAD-2 «Эмуляция + сравнение»: каждая функция-кандидат (листовые и
> нелистовые, если тела вызываемых есть в кандидате) исполняется на хосте
> отдельным процессом-пробой и сравнивается с исполнением оригинального ASM
> на `avr_executor` при тех же входных регистрах: значение возврата, покрытие
> инструкций оригинала и наблюдаемые I/O-события (записи в SFR). Стимулы:
> равномерная сетка «по одному параметру» + пары параметров + конкретные
> кортежи аргументов из мест вызовов в оригинале. Перед сравнением —
> контроль детерминизма: повторный прогон первой пробы на обеих сторонах
> обязан совпасть, иначе вердикт функции UNKNOWN (прибор нестабилен).
> DREAD-3 «Покрытие + мутации»: мутанты кандидатных строк доказанных блоков
> (числовой литерал +1) обязаны опровергаться SMT; kill-rate и выжившие — в отчёт.
>
> Честность: нет g++ — DREAD-2 UNKNOWN; нет сравнимых функций — NOT_VERIFIED;
> I/O-события кандидата недоступны (стабы без лога) и оригинал писал в каналы —
> вердикт функции не выше UNKNOWN; PASS трека — только при порогах покрытия
> и kill-rate и PASS всех сравнённых функций.

Константы модуля: `_STIMULI = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 63, 127, 128, 255)`, `_HOST_COMPILE_TIMEOUT_S = 60`

### Функция `_try_int_entry(value: Any) -> Optional[int]`

### Функция `_stub_headers(root: Path, code: str, *, for_run: bool, io_cells: Optional[dict[str, int]]=None) -> list[str]`

Стабы avr/*.h в root/avr; возвращает имена extern-SFR для определений.

### Функция `host_syntax_check(code: str) -> tuple[Optional[bool], str]`

g++ -fsyntax-only кандидата со стаб-заголовками: (True/False/None, вывод).

### Функция `_smt_status_by_block(strict_lift, program, smt_blocks, timeout_ms) -> dict[tuple[int, int], str]`

### Функция `build_merged(program, heuristic: HeuristicResult, strict_lift, *, smt_blocks=None, smt_timeout_ms: int=5000) -> dict[str, Any]`

Поэтапная замена тел heuristic -> strict с откатом на функциях.

### Функция `_extract_section(code: str, entry: int) -> str`

### Функция `_candidate_signature(code: str, entry: int) -> Optional[tuple[str, list[int]]]`

### Функция `_executor_run(program, entry: int, fn, values: dict[int, int], ret_addrs: list[int]) -> tuple[Optional[int], set[int], str, list[dict]]`

Оригинал по avr_executor: входные регистры -> (r24|r25<<8, посещённые PC, статус, IO-события).

### Функция `_callsite_tuples(program, entry: int, params: list[int]) -> list[tuple[int, ...]]`

Конкретные кортежи аргументов из мест вызовов в оригинале.

### Функция `_transitive_section_text(candidate_code: str, entry: int) -> str`

Текст тела функции и (рекурсивно) тел вызываемых ею функций кандидата.

### Функция `dread2_function_differential(program, candidate_code: str, lift_statuses, *, width_by_entry: Optional[dict[int, int]]=None, entries: Optional[set[int]]=None, max_probes: int=800, probe_timeout_s: int=5) -> dict[str, Any]`

Хост-дифференциал функций: кандидат (g++, процесс на пробу) против оригинального ASM на avr_executor. Сравниваются значение возврата, покрытие инструкций оригинала и наблюдаемые I/O-события (записи в SFR).

### Функция `_mutate_line(line: str, start: int, end: int, original: str) -> str`

### Функция `dread3_mutation_check(sidecar, program, *, timeout_ms: int=5000, max_mutants: int=200) -> dict[str, Any]`

### Функция `run_dread(program, strict_lift, heuristic: HeuristicResult, *, smt_blocks=None, smt_timeout_ms: int=5000, mutation_threshold: float=1.0, coverage_threshold: float=0.8, max_mutants: int=200) -> dict[str, Any]`

## `core.verification.io_observables`

> Модуль:
> Наблюдаемые I/O-каналы из трассы исполнителя + сравнение последовательностей.
>
> Оригинал исполняется на `avr_executor` с включённой трассой; каждое обращение
> к памяти уже записано в `data_accesses` шагов. Здесь из трассы выделяются
> только записи в именованные SFR (по таблице `avr_hardware_defs` для MCU
> программы): это и есть наблюдаемые каналы функции — PORT/DDR, UDR0, TCCR,
> SPDR и т.п. Записи в SREG/SP исключены: это архитектурное состояние
> регистров, а не внешние каналы (его эффекты уже покрыты сравнением
> результата функции). Записи по адресам без имени в таблице не считаются
> каналами — мы их не видим и не выдумываем.
>
> Кандидат на хосте пишет в SFR-переменные стабов; стабы снабжают каждую
> запись в лог (см. ``_stub_headers`` в ``dread.py``), поэтому последовательности
> событий оригинала и кандидата сравниваются напрямую, по адресам и значениям.
> Несовпадение длины — тоже расхождение: лишняя/пропущенная запись наблюдаема.

### Функция `_defs(mcu_type: str)`

### Функция `sfr_name_by_address(mcu_type: str) -> dict[int, str]`

Обратная карта «адрес данных -> имя SFR» для известных регистров МК.

### Функция `io_write_events(trace_steps, mcu_type: str) -> list[dict[str, Any]]`

События записи в именованные SFR из трассы `avr_executor`.

### Функция `channel_summary(events) -> dict[str, Any]`

Сводка по каналам: сколько записей, какие значения, последнее.

### Функция `_pair(ev: dict[str, Any]) -> tuple[str, int]`

### Функция `compare_event_sequences(expected, got) -> dict[str, Any]`

Сравнение последовательностей событий (адрес, значение) по порядку.

### Функция `candidate_writes_sfrs(code: str, sfr_names) -> list[str]`

Имена SFR, в которые кандидат-текст записывает (присваивание, |=, ++...).

### Функция `event_as_dict(ev: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]`

## `core.verification.sketch_ready`

> Модуль:
> Готовый Arduino-скетч из merged-тел + метки готовности.
>
> Скетч собирается из тел merged-трека, а не из evidence в вакууме:
> ``setup()`` — тело reset (+ пре-цикловая часть main), ``loop()`` — тело
> main (бесконечный цикл как есть), ISR — обёртки ``ISR(...)`` вокруг тел.
> Метки: ``SKETCH_NOT_READY`` (нет тел / TODO / не собирается хостом),
> ``SKETCH_READY`` (все тела на месте, хост-синтаксис чист, TODO нет),
> ``SKETCH_VERIFIED`` (дополнительно DREAD PASS и каждая функция закрыта
> SMT по блокам либо DREAD-2 сравнением). Бюджет flash/SRAM без avr-тулкита
> не проверяется и честно помечается UNKNOWN, а не выдумывается.

Константы модуля: `LABEL_READY = 'SKETCH_READY'`, `LABEL_VERIFIED = 'SKETCH_VERIFIED'`, `LABEL_NOT_READY = 'SKETCH_NOT_READY'`

### Функция `_brace_end(code: str, open_idx: int) -> int`

Индекс закрывающей ``}`` для ``{`` в open_idx (пропуск комментариев/строк).

### Функция `_split_functions(code: str) -> tuple[str, dict[int, dict[str, Any]]]`

(пролог, {addr: {sig, params, body, section}}) по определениям fn_0x*.

### Функция `_depths(lines: list[str]) -> list[int]`

Глубина вложенности скобок перед каждой строкой (внутри тела — 0).

### Функция `_clean_body(body: str, *, drop_calls: set[int]=frozenset()) -> str`

Убрать top-level return и вызовы drop_calls; закрыть хвостовую метку ``;``.

### Функция `_ensure_labels(text: str) -> str`

Дописать заглушки меток для всех goto-целей без определения в тексте.

### Функция `_loop_anchor_labels(body_lines: list[str], start: int) -> int | None`

Индекс бесконечной петли: for(;;)/while(1)/метка с goto на себя/диспетчер.

### Функция `_split_main(body: str) -> tuple[str, str, str]`

(decls, pre_loop, loop_part): верхние объявления и тело по бесконечному циклу.

### Функция `_has_inf_loop(body: str) -> bool`

### Функция `_find_main_addr(program, functions: dict, reset_addr: Optional[int]) -> Optional[int]`

main = функция, вызываемая из reset хвостом, либо по имени.

### Функция `_fmt_addr_list(addrs: list[int], limit: int=8) -> str`

Адреса функций компактно: первые `limit` + счётчик остальных.

### Функция `_short_skip_reason(text: str) -> str`

Категория причины пропуска DREAD-2 (для группировки в шапке).

### Функция `_dread_block_reasons(dread_report: Optional[dict]) -> list[str]`

Конкретные гейты, из-за которых DREAD != PASS (для шапки скетча).

### Функция `_smt_verified_functions(smt_blocks: Optional[list]) -> set[int]`

Функции, у которых все не-UNKNOWN блоки SMT-PROVEN и есть хоть один PROVEN.

### Функция `_strip_self_loop_tail(body: str) -> str`

Убрать хвостовую бесконечную петлю ``L: goto L;`` из тела loop().

### Функция `_split_setup_loop(decls_text: str, pre_loop: str, loop_part: str) -> tuple[str, str, list[str]]`

Разделить объявления монолита между setup() и loop().

### Функция `_dedup_decls_in_text(text: str) -> str`

Убрать повторные объявления одного имени внутри одного тела.

### Функция `build_ready_sketch(program, merged_code: str, provenance: dict, dread_report: Optional[dict]=None, smt_blocks: Optional[list]=None, *, check_host: bool=True, classification: Any=None) -> dict[str, Any]`

Собирает скетч из merged-тел и выносит метку готовности.

## `core.version`

> Модуль:
> Версия приложения — единственный источник правды.
>
> pyproject.toml берёт её динамически (tool.setuptools.dynamic), заголовок
> окна, splash-экран, диалог «О программе» и первая строка лога — отсюда же.
> Никаких вторых копий: splash раньше показывал захардкоженный v1.0.0 при
> pyproject 0.1.0.
>
> Релиз: убрать суффикс .devN (версия станет ровно X.Y.Z), переписать
> секцию «Не выпущено» в docs/CHANGELOG.md в релизную с датой, поставить
> тег vX.Y.Z и создать GitHub Release. Между релизами разработка идёт
> к следующему минору с суффиксом .dev0 (PEP 440): после v1.0.0 — 1.1.0.dev0.

### Функция `version_info() -> tuple[int, int, int]`

(major, minor, patch) из __version__; (0, 0, 0) при непарсибельном значении.

### Функция `is_dev_build() -> bool`

True для промежуточных сборок между релизами (суффикс .devN).

## `gui`

## `gui.asm_view_mixin`

> Модуль:
> Методы ASM-редактора MainWindow: оверлей, навигация, закладки и аннотации.

### Класс `AsmViewMixin`

Методы ASM-редактора MainWindow: оверлей, навигация, закладки и аннотации.

#### Метод `_get_raw_asm(self) -> str`

#### Метод `_render_asm_overlay(self, raw_asm: str) -> str`

#### Метод `_sync_asm_bookmarks(self) -> None`

#### Метод `_set_raw_asm(self, text: str) -> None`

#### Метод `_current_asm_anchor(self) -> tuple[str | None, int]`

#### Метод `_restore_asm_anchor(self, addr: str | None, fallback_line: int) -> None`

#### Метод `_on_overlay_toggled(self, checked: bool) -> None`

#### Метод `_on_asm_view_options_changed(self) -> None`

#### Метод `_push_asm_nav(self, line_no: int) -> None`

#### Метод `_update_nav_buttons(self) -> None`

#### Метод `_nav_asm_back(self) -> None`

#### Метод `_nav_asm_forward(self) -> None`

#### Метод `_jump_to_asm_target(self, token: str, *, record_history: bool=True) -> None`

#### Метод `_on_asm_bookmark_toggled(self, line_no: int) -> None`

#### Метод `_resolve_symbol_at_asm_cursor(self) -> tuple[str | None, str | None, str]`

Возвращает (kind, key_or_addr, display_name) для текущей строки/слова в ASM.

#### Метод `_on_asm_overlay_shortcut(self, key: str) -> None`

#### Метод `_show_asm_context_menu(self, pos) -> None`

#### Метод `_asm_rename_at_cursor(self) -> None`

#### Метод `_asm_edit_comment_at_cursor(self, kind: str='eol') -> None`

#### Метод `_asm_promote_at_cursor(self) -> None`

#### Метод `_asm_show_xrefs_at_cursor(self) -> None`

#### Метод `_asm_show_cfg_at_cursor(self) -> None`

#### Метод `_asm_decompile_at_cursor(self) -> None`

#### Метод `action_export_renamed_asm(self) -> None`

## `gui.copyable_message_boxes`

> Модуль:
> Make all QMessageBox dialogs copyable without changing every call site.

### Класс `CopyableMessageBoxFilter(QObject)`

Adds selectable text and a Copy button to every QMessageBox in the app.

#### Метод `eventFilter(self, watched, event)`

#### Метод `_make_copyable(self, box: QMessageBox) -> None`

#### Метод `_make_long_text_scrollable(box: QMessageBox) -> None`

#### Метод `_copy_contents(box: QMessageBox) -> None`

### Функция `install_copyable_message_boxes(app: QApplication) -> CopyableMessageBoxFilter`

Install and retain the app-wide QMessageBox copyability filter.

## `gui.highlighters`

### Класс `AsmHighlighter(QSyntaxHighlighter)`

#### Метод `__init__(self, parent=None, theme_name: str='dark')`

#### Метод `set_theme(self, theme_name: str='dark') -> None`

#### Метод `highlightBlock(self, text: str)`

### Класс `CppHighlighter(QSyntaxHighlighter)`

#### Метод `__init__(self, parent=None, theme_name: str='dark')`

#### Метод `set_theme(self, theme_name: str='dark') -> None`

#### Метод `highlightBlock(self, text: str)`

## `gui.icons`

### Функция `create_app_icon(size: int=256) -> QIcon`

Генерирует высокодетализированную иконку микроконтроллера/чипа с подсветкой

## `gui.ir_tabs_mixin`

> Модуль:
> Вкладки «ASM-скелет» и «IR-скелет» правой панели и генерация C++ из IR.

Константы модуля: `MAIN_TAB_ASM = 'asm'`, `MAIN_TAB_ARDUINO = 'arduino'`, `MAIN_TAB_ASM_SKELETON = 'asm_skeleton'`, `MAIN_TAB_IR_SKELETON = 'ir_skeleton'`, `MAIN_TAB_STRINGS = 'strings'`, `MAIN_TAB_HEX = 'hex'`, `MAIN_TAB_GRAPH = 'graph'`, `MAIN_TAB_CPP_STRICT = 'cpp_strict'`, `MAIN_TAB_CPP_HEURISTIC = 'cpp_heuristic'`, `MAIN_TAB_PSEUDO_C = 'pseudo_c'`, `MAIN_TAB_C_SKELETON = 'c_skeleton'`, `MAIN_TAB_MERGED_CPP = 'merged_cpp'`

### Класс `IrTabsMixin`

Скелеты строятся только по кнопке из текущего ASM.

#### Метод `_make_skeleton_page(self, theme_name: str, buttons: list) -> tuple`

#### Метод `_make_track_page(self, theme_name: str, regen_button: QPushButton | None=None) -> tuple`

Страница трека плана v2: read-only C++-редактор + статусная строка.

#### Метод `_build_main_tabs(self, asm_page: QWidget, strings_widget: QWidget, hex_widget: QWidget, graph_widget: QWidget, theme_name: str) -> QTabWidget`

Единый центральный QTabWidget: ASM/треки C++/Arduino/скелеты/строки/hex/граф.

#### Метод `_project_root(self) -> Path | None`

#### Метод `_write_if_changed(self, path: Path, text: str) -> bool`

Пишет файл только если содержимое изменилось (без трения mtime).

#### Метод `_write_stage_file(self, stage: str, text: str) -> Path | None`

Записать результат стадии в её канонический файл проекта.

#### Метод `_report_stage_regenerated(self, stage: str, written: Path | None) -> None`

Статус-бар после перегенерации: стадия + куда записан файл.

#### Метод `_on_strings_changed(self, text: str) -> None`

Список строк обновился → файл strings.txt проекта.

#### Метод `_notes_path(self) -> Path | None`

#### Метод `_load_notes_from_disk(self, *, force: bool=False) -> None`

Текст notes.md — в редактор заметок (только при смене проекта, чтобы не затирать несохранённые правки при частом refresh).

#### Метод `_save_notes_now(self) -> None`

#### Метод `_ensure_project_docs(self) -> None`

Офлайн-документация проекта: docs/index.html со ссылками на артефакты. Генерируется статично (без сети), переписывается только при изменениях.

#### Метод `_make_page_placeholder(self) -> QWidget`

Стартовая страница без открытого проекта/файла.

#### Метод `_make_notes_page(self, theme_name: str) -> QWidget`

Страница заметок проекта (файл notes.md проекта).

#### Метод `_graph_index(self) -> int`

Индекс постоянной вкладки графа, -1 если её вдруг нет.

#### Метод `_hide_graph_close_button(self) -> None`

У постоянной вкладки графа кнопки закрытия нет (индексы плавают из-за placeholder, поэтому прячем заново после структурных изменений).

#### Метод `_page_index(self, key: str) -> int`

Индекс открытой страницы по ключу, -1 если она не открыта. Граф — постоянная вкладка вне _open_pages.

#### Метод `_resync_page_indices(self) -> None`

Индексы открытых страниц — по фактическим позициям виджетов в вкладках.

#### Метод `ensure_main_page(self, key: str) -> int`

Открывает (если не открыта) страницу типа key и делает её активной. Placeholder-вкладка при этом убирается (она видна только без страниц). Граф — исключение: постоянная вкладка, её просто активируют.

#### Метод `_on_main_tab_changed(self, index: int) -> None`

Смена активной страницы (страховка): placeholder не должен жить рядом с открытыми страницами — убираем его, если вдруг появился.

#### Метод `_on_main_tab_close(self, index: int) -> None`

Закрытие вкладки по крестику: страница возвращается в пул (не уничтожается, removeTab сам reparent'ит виджет); документы уничтожаются. Вкладка графа постоянная — закрытие игнорируется.

#### Метод `_set_cpp_button_tips(self) -> None`

#### Метод `_retranslate_right_tabs(self) -> None`

#### Метод `_apply_skeleton_theme(self, theme_name: str) -> None`

#### Метод `_clear_skeletons(self) -> None`

#### Метод `_skeleton_key(self) -> tuple`

#### Метод `_update_skeleton_status(self) -> None`

#### Метод `_function_names_for_analysis(self) -> tuple[dict, dict]`

Имена функций для кода и отдельно гипотезы слоя [AUTO] для скелетов.

#### Метод `_build_ir(self) -> IRProgram | None`

Строит IR из текущего ASM и обновляет обе вкладки скелетов.

#### Метод `_jump_from_skeleton(self, token: str) -> None`

#### Метод `action_build_skeletons(self, show_tab: str=ASM_SKELETON_TAB) -> bool`

#### Метод `_dual_track_program(self)`

IRProgram из текущего ASM (через _build_ir) или None с диалогом.

#### Метод `action_show_strict_track(self) -> bool`

Строгий трек плана v2: доказанный лифтинг + SMT по блокам (вкладка).

#### Метод `action_show_heuristic_track(self) -> bool`

Эвристический трек: полная программа с догадками GUESS (вкладка).

#### Метод `action_show_pseudo_c_track(self) -> bool`

Псевдо-C: читаемое представление прошивки (вкладка).

#### Метод `action_show_c_skeleton_track(self) -> bool`

C-скелет: вся программа одним читаемым C-файлом (вкладка).

#### Метод `_project_sketch_dir(self) -> Path | None`

Каталог скетча проекта (reconstructed_src, плоско) или None.

#### Метод `_doc_stage(self, doc_path: str) -> str | None`

Каноническая стадия файла документа дерева проекта или None.

#### Метод `_variant_for_doc_path(self, doc_path: str) -> str | None`

Вариант компиляции по пути документа дерева проекта.

#### Метод `_current_variant_editor(self)`

(variant, editor) текущей открытой страницы или (None, None).

#### Метод `_adopt_doc_editor_text(self, variant: str, editor) -> None`

Перенести текст документ-вкладки варианта в pool-редактор.

#### Метод `_variant_compile_prereqs(self, variant: str) -> Path | None`

Общие проверки компиляции варианта; возвращает build-каталог или None.

#### Метод `action_compile_current_variant(self) -> None`

Компиляция варианта ТЕКУЩЕЙ вкладки в HEX.

#### Метод `action_check_current_syntax(self) -> None`

Проверка синтаксиса варианта ТЕКУЩЕЙ вкладки.

#### Метод `action_run_current_variant(self) -> None`

Хост-запуск варианта ТЕКУЩЕЙ вкладки (хост-g++ + стабы, таймаут).

#### Метод `action_build_all_variants(self) -> None`

Собрать HEX всех вариантов каталога скетча проекта.

#### Метод `action_show_dependencies(self) -> None`

Диалог зависимостей: заголовки вариантов × тулчейны × ядро Arduino.

#### Метод `action_install_libraries(self, names) -> None`

Установка отсутствующих библиотек через arduino-cli (кнопка в диалоге «Зависимости»). Сеть — только после явного подтверждения пользователя; сами имена дополнительно санитизируются перед worker'ом.

#### Метод `action_show_profiler(self) -> None`

Профиль прошивки: статика IR сразу, динамический прогон — воркером.

#### Метод `action_show_merged_track(self) -> bool`

Merged-трек DREAD-1/2/3 (вкладка): синхронно, кап мутантов ограничен.

#### Метод `action_regenerate_stage(self, stage: str) -> None`

Кнопка «Перегенерировать» стадии: пересчёт из текущего ASM, показ вкладки и запись результата в папку проекта (пути файла стадии — core.artifacts.stage_relpath; те же имена, что у конвейера).

#### Метод `_regenerate_asm_stage(self) -> None`

Стадия ASM: если в проекте есть оригинал прошивки — повторное дизассемблирование (воркер дизассемблера; он же пишет disasm/firmware.asm и проверяет бит-в-бит). Без HEX-оригинала — перерендер текущего листинга (overlay/подмены заново) и запись сырого ASM в disasm/firmware.asm.

#### Метод `action_rebuild_project_folders(self) -> None`

Пересборка папок проекта: все стадии подряд, файлы перезаписываются.

#### Метод `_make_arduino_page(self, theme_name: str) -> QWidget`

#### Метод `_update_arduino_board_label(self) -> None`

#### Метод `_arduino_project_name(self) -> str`

#### Метод `_arduino_kwargs(self) -> dict`

#### Метод `action_arduino_evidence(self) -> None`

#### Метод `action_arduino_generate(self) -> None`

#### Метод `_pick_board_fqbn(self)`

Диалог выбора платы для сборки скетча.

#### Метод `_ensure_board_fqbn(self, *, prompt: bool=True) -> str | None`

FQBN для сборки скетча без тупикового предупреждения.

#### Метод `action_arduino_compile(self) -> None`

#### Метод `action_auto_reconstruct(self) -> None`

Реформа R4: последовательный конвейер одной кнопкой.

#### Метод `_show_arduino_tab(self) -> None`

#### Метод `_set_arduino_texts(self, ino: str='', native: str='') -> None`

Сохранить тексты обоих источников; редактор показывает активный.

#### Метод `_show_arduino_source(self, kind: str) -> None`

Переключить редактор Arduino-страницы .ino <-> native.cpp (правки сохраняются).

#### Метод `_load_arduino_slot_from_disk(self, kind: str) -> None`

Ленивая загрузка пустого слота из файлов проекта (после reopen).

#### Метод `_read_project_text(self, path: Path) -> str | None`

#### Метод `_open_project_file(self, path_str: str) -> None`

Открыть файл из дерева проекта (v2+): исходники (asm/cpp/c/h/ino, включая native.cpp и скелеты) — собственная редактируемая вкладка-файл: несколько файлов одного типа открыты одновременно, каждый в своей вкладке (не затирают рабочие редакторы инструментов); hex→страница HEX, strings.txt→строки, notes.md→заметки, прочее→read-only документ-вкладка. Граф файлом не открывается — это постоянная вкладка окна.

#### Метод `_open_hex_project_file(self, path: Path) -> None`

HEX-файл → страница HEX: инспектор бинарника по этому файлу.

#### Метод `_save_file_tab(self, editor, path: Path) -> None`

Сохранить редактируемую файловую вкладку обратно в её файл проекта.

#### Метод `_doc_kind_buttons(self, kind: str | None, editor=None) -> list`

Кнопки специфичного функционала прямо на вкладке-файле дерева.

#### Метод `_make_doc_header(self, path: Path, buttons: list, on_save=None) -> QWidget`

Шапка документ-вкладки: имя файла, кнопки функционала её представления (больше трёх уезжают во вторую строку, как на скелетных pool-страницах) и «Сохранить» для редактируемых вкладок.

#### Метод `_open_file_tab(self, path: Path) -> None`

Исходный файл проекта — собственная редактируемая вкладка с кнопкой «Сохранить» в свой файл. Несколько файлов одного типа (cpp, ino, asm…) открываются одновременно в разных вкладках и не затирают друг друга и рабочие редакторы инструментов (треки C++/asm_editor/Arduino).

#### Метод `_open_document_tab(self, path: Path) -> None`

Документ из дерева — read-only вкладка следом за открытыми страницами.

#### Метод `_close_doc_tab(self, entry: dict) -> None`

Закрыть документ-вкладку и сдвинуть индексы оставшихся.

#### Метод `_drop_start_placeholders(self) -> None`

Закрыть стартовую вкладку(и): она нужна только до открытия проекта (и до первой открытой страницы).

#### Метод `_refresh_project_files(self) -> None`

Перестроить дерево файлов проекта (dock слева); вызывается при открытии/смене проекта. Также подгружает заметки (при смене проекта) и обновляет офлайн-документацию. При открытом проекте стартовая вкладка закрыта.

### Функция `_bullet_list(reasons: list) -> str`

Первые 15 причин отказа для диалога.

## `gui.main_window`

### Класс `MainWindow(AsmViewMixin, IrTabsMixin, PinListMixin, WorkerResultsMixin, QMainWindow)`

#### Метод `__init__(self, toolchain: ToolchainPaths | None=None, workspace_dir: str | Path | None=None)`

#### Метод `_point_tempdir(self) -> None`

Весь временный след приложения — внутри проекта (.tmp), а не в системном %TEMP%: tempfile.tempdir виден всем воркерам процесса. Без открытого проекта — <workspace>/.tmp.

#### Метод `_discover_toolchain(force_refresh: bool=False) -> ToolchainPaths`

#### Метод `_extra_backend_paths() -> dict[str, str | None]`

#### Метод `_select_backend(self) -> None`

#### Метод `_init_services(self) -> None`

#### Метод `_build_orchestrator() -> AIOrchestrator`

#### Метод `_build_firmware_agent(self) -> FirmwareAgent`

#### Метод `_init_menu(self)`

#### Метод `_init_ui(self)`

#### Метод `_build_asm_page(self, theme_name)`

Страница ASM: шапки с кнопками/опциями overlay, редактор, строки/hex-энтропия/граф.

#### Метод `_build_docks(self, theme_name)`

Доки вокруг центральной области: файлы проекта, терминалы, проблемы, AI, отладчик, Git-окно.

#### Метод `_build_toolbars(self, theme_name)`

Ряды тулбара (МК/панели, конвейер, генерация) и статус-бар; завершает resizeDocks.

#### Метод `_fit_initial_geometry(self) -> None`

Подбирает стартовый размер окна под доступную область экрана (с учётом DPI-масштаба).

#### Метод `_refresh_simavr_actions(self) -> None`

Кнопки I/O-верификации (simavr) активны только при найденном simavr.

#### Метод `_update_backend_status_label(self) -> None`

#### Метод `_on_mcu_changed(self) -> None`

#### Метод `_set_mcu_selector(self, mcu_type: str) -> None`

#### Метод `_refresh_analysis_views(self) -> None`

#### Метод `_resolve_addr_label(self, addr_hex: str) -> str`

#### Метод `_analysis_db_busy(self) -> bool`

Фоновый автоанализ/агент заменит AnalysisDB своим результатом, и правки пропадут.

#### Метод `_persist_analysis_db(self) -> None`

#### Метод `_report_analysis_db_warning(self) -> None`

#### Метод `_reset_agent_session(self) -> None`

#### Метод `_reload_binary_inspector(self) -> None`

#### Метод `_bind_git_tracker(self) -> None`

#### Метод `_auto_commit(self, message: str) -> None`

#### Метод `action_open_git_window(self) -> None`

#### Метод `action_open_git_terminal(self) -> None`

#### Метод `_jump_to_hex(self, address: int) -> None`

#### Метод `_on_dock_run_agent(self, goal: str, read_only: bool) -> None`

#### Метод `action_clear_agent_chat(self) -> None`

#### Метод `action_save_asm(self) -> None`

#### Метод `_active_doc_editor(self)`

Редактор текущей документ-вкладки дерева проекта или None.

#### Метод `_active_cpp_editor(self)`

Редактор C++ для compile/check/save/агента: текущий вариант → документ-вкладка → heuristic-пул (главная рабочая поверхность C++ после удаления legacy-страницы reconstructed.cpp).

#### Метод `_active_cpp_text(self) -> str`

#### Метод `_save_path_for_active_cpp(self, editor) -> Path | None`

Куда сохранять текст активного C++: свой файл документ-вкладки, канонический файл трека или legacy reconstructed.cpp (фолбэк).

#### Метод `action_save_cpp(self) -> None`

#### Метод `_save_all_editors_for_git(self) -> None`

#### Метод `_on_git_file_restored(self, rel_path: str) -> None`

#### Метод `retranslate_ui(self) -> None`

Обновляет все видимые тексты главного окна и доков без перезапуска.

#### Метод `_set_pipeline_enabled(self, enabled: bool) -> None`

#### Метод `_start_worker(self, action_name: str, progress_msg: str, **kwargs) -> bool`

#### Метод `_cleanup_worker(self) -> None`

#### Метод `apply_theme(self)`

#### Метод `open_settings(self)`

#### Метод `open_help(self, doc_name=None)`

#### Метод `open_about(self)`

#### Метод `action_new_project(self)`

#### Метод `action_open_project(self)`

#### Метод `_open_project_at(self, selected: str, *, quiet: bool=False) -> bool`

Открыть проект по пути: диалог «Открыть проект», подменю недавних проектов и автовосстановление сессии при запуске. quiet=True — без модальных предупреждений об ошибке (стартовое восстановление: битый/исчезнувший проект просто убирается из сессии).

#### Метод `_worker_is_running(self) -> bool`

#### Метод `_remember_current_project(self) -> None`

Запомнить текущий проект в сессии (список недавних + последний).

#### Метод `_refresh_recent_projects_menu(self) -> None`

Пересобрать подменю «Недавние проекты» из конфига сессии.

#### Метод `_open_recent_project(self, path_str: str) -> None`

Открыть проект из подменю недавних; исчезнувший — убрать из списка.

#### Метод `_clear_recent_projects(self) -> None`

#### Метод `_restore_last_project_session(self) -> None`

Автовосстановление при запуске: открыть последний проект, если настройка включена, а каталог ещё существует.

#### Метод `action_open_hex(self)`

#### Метод `action_dump_mcu(self)`

#### Метод `action_flash_mcu(self)`

#### Метод `action_disasm_verify(self)`

#### Метод `action_reasm_verify(self)`

#### Метод `action_ai_reconstruct(self)`

#### Метод `action_run_agent(self, goal: str, read_only: bool=False, review: bool=False)`

#### Метод `action_stop_agent(self)`

#### Метод `action_undo_analysis(self)`

#### Метод `action_redo_analysis(self)`

#### Метод `action_promote_symbol(self, symbol_key: str)`

#### Метод `action_analyze_reachability(self) -> None`

Show conservative reachable ASM regions from reset and named ISR roots.

#### Метод `action_static_analyze(self) -> None`

#### Метод `action_clear_auto_layer(self) -> None`

#### Метод `action_import_symbols(self) -> None`

#### Метод `action_load_device_desc(self) -> None`

#### Метод `action_load_signatures(self) -> None`

#### Метод `_restore_persisted_databases(self) -> None`

Восстановить описание МК и автоизвлечённую базу сигнатур при старте.

#### Метод `action_extract_signatures_current(self) -> None`

Выучить сигнатуры из текущей прошивки по уже известным именам функций.

#### Метод `action_extract_signatures_elf(self) -> None`

Выучить сигнатуры из ELF с символами (своя сборка .ino через arduino-cli, Arduino IDE build-артефакт *.ino.elf и т.п.).

#### Метод `action_build_signature_corpus(self) -> None`

Пакетно: сгенерировать каталог учебных скетчей, скомпилировать каждый офлайн и выучить сигнатуры из ELF в пользовательскую базу.

#### Метод `action_firmware_diff(self) -> None`

#### Метод `_open_active_find(self, replace: bool=False) -> None`

#### Метод `_open_active_goto(self) -> None`

#### Метод `_open_goto_dialog(self, is_cpp: bool=False) -> None`

#### Метод `action_rizin_import(self) -> None`

#### Метод `_goto_cpp_symbol(self, token: str) -> None`

#### Метод `action_check_cpp_syntax(self) -> None`

#### Метод `action_compile_cpp(self)`

#### Метод `_simulide_setup(self, *, force_prompt: bool=False)`

Get an explicit circuit and MCU. SR2 has no PICSimLab-style I/O API.

#### Метод `_simulide_executable(self)`

#### Метод `action_select_simulide_circuit(self)`

#### Метод `action_show_simulide_mcus(self)`

#### Метод `action_compare_simulide(self)`

Prepare two identical circuit copies; manual observation is required.

#### Метод `action_auto_verify_simulide(self, *, edit: bool=False)`

Execute an explicit repeatable scenario with a capable external runner.

#### Метод `action_verify_sketch_simulide(self)`

R7: SimulIDE-пары оригинал vs HEX сгенерированного скетча.

#### Метод `action_compare_simulide_vcd(self)`

Compare recorded channels without assuming pin names or board type.

#### Метод `action_compare_simulide_traces(self)`

Compare user-supplied pin captures; never claim to control SR2.

#### Метод `action_run_simulide(self)`

Prepare an isolated circuit and open it in the external simulator.

#### Метод `_reconstructed_build_state(self) -> tuple[Path, str | None]`

Путь к reconstructed.hex и причина, по которой он не соответствует коду C++.

#### Метод `action_verify_io(self)`

#### Метод `_toggle_terminal_dock(self)`

#### Метод `_toggle_cmd_terminal_dock(self)`

#### Метод `_toggle_problems_dock(self)`

#### Метод `_toggle_debugger_dock(self)`

#### Метод `_toggle_ai_dock(self)`

#### Метод `closeEvent(self, event)`

Останавливает фоновые потоки и закрывает COM-порт до уничтожения окна.

## `gui.menu_builder`

> Модуль:
> Построение главного меню окна (выделено из MainWindow._init_menu).
>
> Механика та же: функция получает окно и создаёт меню/действия на нём;
> атрибуты act_m_* и _pipeline_actions живут на самом окне, поэтому
> retranslate_ui и остальные методы MainWindow работают без изменений.

### Функция `build_menus(win) -> None`

## `gui.pin_list_mixin`

> Модуль:
> Список пинов в начале C++: анализ идёт в фоне по текущему ASM.

### Функция `_utf16_length(text: str) -> int`

### Класс `PinListMixin`

Добавляет и обновляет в редакторе C++ список управляемых и читаемых пинов.

#### Метод `_without_inserted_pins(self, code: str) -> str`

Код без списка пинов, вставленного анализом: тот строится заново.

#### Метод `action_list_pins(self) -> None`

#### Метод `_main_cpp_editor(self)`

Главная рабочая поверхность C++: heuristic-пул (после удаления legacy-страницы reconstructed.cpp); фолбэк на cpp_editor для голых экземпляров миксина в тестах.

#### Метод `_pins_supported(self) -> bool`

#### Метод `action_generate_cpp_from_ir(self) -> None`

C++ из IR в основной редактор + фоновый список пинов.

#### Метод `_request_pin_list(self, *, note: str='', save: bool=False) -> None`

Вызывается после замены C++. Идущая фоновая задача сначала завершится.

#### Метод `_start_pending_pin_list(self) -> None`

#### Метод `_apply_pin_list(self, result: dict, *, note: str='', save: bool=False) -> None`

## `gui.pipeline_worker`

> Модуль:
> Фоновый поток MainWindow для долгих операций.

### Класс `PipelineWorker(QThread)`

#### Метод `__init__(self, action_name: str, progress_msg: str='', **kwargs)`

#### Метод `request_cancel(self) -> None`

#### Метод `_disassemble_sections_objdump(self, sections, mcu_type, search_dirs=None) -> str`

ASM-текст ELF-секций через objdump-бэкенд по архитектуре MCU.

#### Метод `run(self)`

#### Метод `_run_arduino_pipeline(self) -> None`

Реформа R2–R4: доказательства / генерация скетча / полный конвейер в фоне.

#### Метод `_run_pin_usage(self) -> None`

## `gui.splash_screen`

> Модуль:
> gui/splash_screen.py
> Draggable and centered splash screen with flexible API.

### Класс `AppSplashScreen(QWidget)`

#### Метод `__init__(self, parent=None)`

#### Метод `_init_ui(self)`

#### Метод `_center_on_screen(self)`

Центрирование окна на активном мониторе.

#### Метод `mousePressEvent(self, event)`

#### Метод `mouseMoveEvent(self, event)`

#### Метод `mouseReleaseEvent(self, event)`

#### Метод `set_message(self, message: str)`

#### Метод `set_progress(self, value: int, message: str=None)`

#### Метод `showMessage(self, message: str, alignment=None, color=None)`

#### Метод `finish(self, main_window=None)`

## `gui.theme_manager`

> Модуль:
> gui/theme_manager.py
> Global QSS themes and theme-aware editor/highlighter palettes.

Константы модуля: `THEMES = {'dark': 'Ultra Charcoal', 'light': 'Clean Light', 'matrix': 'Matrix Terminal…`, `_PALETTES = {'dark': {'accent': '#0EA5E9', 'accent_strong': '#0284C7', 'accent_text': '#3…`

### Функция `normalize_theme_name(theme_name: str='dark') -> str`

### Функция `get_editor_palette(theme_name: str='dark') -> Dict[str, str]`

Возвращает словарь цветов для редакторов, подсветки синтаксиса и терминала.

### Функция `_build_qss(p: Dict[str, str], font_family: str) -> str`

### Класс `ThemeManager`

#### Метод `get_stylesheet(cls, theme_name: str='dark') -> str`

### Функция `get_theme_stylesheet(theme_name: str='dark') -> str`

### Функция `apply_theme(target, theme_name: str='dark')`

## `gui.widgets`

## `gui.widgets.about_dialog`

> Модуль:
> Диалог «О программе»: версия приложения и окружение.
>
> Версия — из единственного источника (core.version.__version__); те же
> строки Python/Qt полезны в багрепортах («какая версия и на чём собран»).

### Класс `AboutDialog(QDialog)`

Краткая карточка приложения: имя, версия, описание, Python/Qt.

#### Метод `__init__(self, parent=None)`

## `gui.widgets.agent_review_dialog`

> Модуль:
> Диалог просмотра и выборочного принятия изменений внутреннего AI-агента.

### Класс `AgentReviewDialog(QDialog)`

Позволяет принять/отклонить каждую правку агента (Было -> Стало) перед применением.

#### Метод `__init__(self, changes: List[ProposedChange], parent=None)`

#### Метод `_setup_ui(self) -> None`

#### Метод `_set_all_checked(self, checked: bool) -> None`

#### Метод `_update_apply_label(self) -> None`

#### Метод `selected_changes(self) -> List[ProposedChange]`

#### Метод `promote_to_user(self) -> bool`

## `gui.widgets.ai_dock`

### Класс `AIDockWidget(QWidget)`

Панель анализа, аудита, слоёв символов и опционального AI-агента (Git вынесен в отдельное окно).

#### Метод `__init__(self, parent=None, theme_name: str='dark')`

#### Метод `update_ai_mode_banner(self) -> None`

#### Метод `_emit_run_agent(self) -> None`

#### Метод `_emit_clear_agent(self) -> None`

#### Метод `clear_agent_chat(self) -> None`

#### Метод `review_before_apply(self) -> bool`

#### Метод `_emit_promote(self) -> None`

#### Метод `_on_symbol_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None`

#### Метод `_on_finding_double_clicked(self, item: QListWidgetItem) -> None`

#### Метод `set_agent_busy(self, busy: bool) -> None`

#### Метод `append_agent_log(self, text: str) -> None`

#### Метод `set_history_state(self, can_undo: bool, can_redo: bool, count: int) -> None`

#### Метод `set_symbols(self, symbols: list[dict[str, Any]]) -> None`

#### Метод `_render_symbols(self) -> None`

#### Метод `apply_theme(self, theme_name: str='dark') -> None`

#### Метод `retranslate_ui(self) -> None`

#### Метод `set_v1_status(self, is_exact: bool, match_pct: float, sha256_val: str)`

#### Метод `set_v1_read_only(self, backend_name: str, note: str='')`

#### Метод `set_v2_status(self, is_match: bool, match_pct: float, *, is_mock: bool=False, inconclusive: bool=False, reason: str='')`

#### Метод `set_bugs(self, bugs: list[Any])`

#### Метод `set_notes(self, notes: str)`

#### Метод `set_xrefs(self, xrefs_map: dict[str, list[dict[str, Any]]], name_resolver=None) -> None`

#### Метод `focus_xref_target(self, target_addr: str) -> None`

## `gui.widgets.code_editor`

> Модуль:
> Улучшенный редактор кода для ASM и C/C++:
> - номера строк и визуальные маркеры закладок (Ctrl+B);
> - подсветка текущей строки (в т.ч. мягкая в режиме Overlay/Read-Only);
> - подсветка всех вхождений слова под курсором (в видимой области — быстро на Mega 2560);
> - подсветка парных скобок () {} [];
> - переключение строкового комментария (Ctrl+/);
> - масштабирование шрифта (Ctrl+Колесо мыши);
> - Ctrl+Click / F12 -> сигнал goto_requested(token);
> - в Read-Only режиме (overlay) — одиночные клавиши N, ;, :, X, P -> overlay_shortcut_requested(key);
> - встроенная панель поиска и замены FindReplaceBar (Ctrl+F / Ctrl+H / Esc).

Константы модуля: `_BRACKET_PAIRS = {'(': ')', '[': ']', '{': '}'}`, `_MAX_HIGHLIGHT_MATCHES = 200`, `_MIN_FONT_PT = 7`, `_MAX_FONT_PT = 24`

### Класс `LineNumberArea(QWidget)`

#### Метод `__init__(self, editor: 'CodeEditor')`

#### Метод `sizeHint(self) -> QSize`

#### Метод `paintEvent(self, event) -> None`

#### Метод `mousePressEvent(self, event: QMouseEvent) -> None`

### Класс `FindReplaceBar(QWidget)`

Компактная панель поиска и замены, привязываемая к CodeEditor.

#### Метод `__init__(self, editor: 'CodeEditor', parent: Optional[QWidget]=None)`

#### Метод `open_bar(self, *, replace: bool=False) -> None`

#### Метод `hide_bar(self) -> None`

#### Метод `keyPressEvent(self, event: QKeyEvent) -> None`

#### Метод `_find_flags(self, backward: bool=False) -> QTextDocument.FindFlag`

#### Метод `_on_query_changed(self) -> None`

#### Метод `_update_count(self) -> None`

#### Метод `_find(self, backward: bool) -> bool`

#### Метод `find_next(self) -> bool`

#### Метод `find_prev(self) -> bool`

#### Метод `replace_one(self) -> bool`

#### Метод `replace_all(self) -> int`

### Класс `CodeEditor(QPlainTextEdit)`

Моноширинный редактор с навигацией, закладками, подсветкой вхождений и скобок.

#### Метод `__init__(self, parent=None, theme_name: str='dark', comment_prefix: str='//')`

#### Метод `apply_theme(self, theme_name: str='dark') -> None`

Обновляет цвета редактора, подсветки текущей строки и поля номеров строк.

#### Метод `set_bookmarks(self, line_numbers_1based: Set[int]) -> None`

#### Метод `set_diagnostics(self, diagnostics) -> None`

Подсветка проблем компилятора: диагностики {line(1-based), severity}.

#### Метод `clear_diagnostics(self) -> None`

#### Метод `_on_text_changed_clear_diags(self) -> None`

#### Метод `diagnostics_count(self) -> int`

#### Метод `toggle_bookmark_at_line(self, line_1based: Optional[int]=None) -> None`

#### Метод `toggle_bookmark_at_y(self, y: int) -> None`

#### Метод `goto_line(self, line_1based: int) -> None`

Плавно переводит курсор на указанную 1-based строку и центрирует её.

#### Метод `word_under_cursor(self, cursor: Optional[QTextCursor]=None) -> str`

#### Метод `toggle_comment(self) -> None`

Комментирует/раскомментирует текущую строку или выделенный блок.

#### Метод `keyPressEvent(self, event: QKeyEvent) -> None`

#### Метод `mouseReleaseEvent(self, event: QMouseEvent) -> None`

#### Метод `wheelEvent(self, event: QWheelEvent) -> None`

#### Метод `line_number_area_width(self) -> int`

#### Метод `update_line_number_area_width(self, _) -> None`

#### Метод `update_line_number_area(self, rect, dy: int) -> None`

#### Метод `resizeEvent(self, event) -> None`

#### Метод `highlight_current_line(self) -> None`

#### Метод `_find_matching_bracket(self, cur: QTextCursor) -> Optional[tuple[int, int]]`

#### Метод `_update_extra_selections(self) -> None`

#### Метод `lineNumberAreaPaintEvent(self, event) -> None`

## `gui.widgets.code_overview`

> Модуль:
> Small, sampled code overview for ASM/C++ editors; never copies the document.
>
> Painting is bounded by widget height, not firmware size. Click/drag to jump to a
> line; the translucent band marks the currently visible part of the document.

### Класс `CodeOverview(QWidget)`

#### Метод `__init__(self, editor, parent=None)`

#### Метод `paintEvent(self, event)`

#### Метод `_jump(self, y: float) -> None`

#### Метод `mousePressEvent(self, event)`

#### Метод `mouseMoveEvent(self, event)`

## `gui.widgets.debug_monitor_dock`

> Модуль:
> Док «Отладчик и монитор»: оболочка GUI поверх core/debugger + core/system_monitor.
>
> Логика (шаги, breakpoints, покрытие) полностью в Qt-независимом ядре;
> виджет только отображает снимок монитора и вызывает кнопки. Подмножество
> инструкций исполнителя честно видно в статусе: неподдержанная инструкция
> останавливает сессию с причиной, а не пропускается молча.

Константы модуля: `_WATCH_MEMORY = (35, 36, 37, 38, 39, 40, 41, 42, 43, 93, 94, 95)`

### Класс `DebugMonitorDockWidget(QWidget)`

Панель отладки: step/continue, breakpoints, регистры и покрытие.

#### Метод `__init__(self, parent: Optional[QWidget]=None, *, theme_name: str='dark')`

#### Метод `bind_program(self, program: Optional[IRProgram], *, start_entry: Optional[int]=None) -> bool`

Создаёт сессию отладчика; False — если IR недоступна (статус подскажет).

#### Метод `apply_theme(self, theme_name: str) -> None`

#### Метод `_on_step(self) -> None`

#### Метод `_on_step_over(self) -> None`

#### Метод `_on_continue(self) -> None`

#### Метод `_on_toggle_breakpoint(self) -> None`

#### Метод `_refresh_controls(self) -> None`

#### Метод `_refresh_view(self, note: str='') -> None`

## `gui.widgets.dependencies_dialog`

> Модуль:
> Диалог «Зависимости проекта»: заголовки × компоненты + состояние тулчейнов.

### Класс `DependenciesDialog(QDialog)`

Отчёт `core.dependencies.dependency_report` таблицей и текстом.

#### Метод `__init__(self, report: dict, parent: Optional[object]=None, on_install=None)`

## `gui.widgets.docs_overview`

> Модуль:
> Мини-карта длинного документа справки (аналог карты кода редактора).
>
> Документы справки вроде MODULE_REFERENCE.md тянутся на тысячи строк —
> листать их колёсиком неудобно. Мини-карта справа от текста рисует сэмплы
> блоков всего документа (заголовки — акцентной линией на всю ширину),
> полоса видимой части подсвечена; щелчок или перетаскивание прыгает к
> соответствующей позиции прокрутки, как в CodeOverview редакторов кода.

### Класс `DocsOverview(QWidget)`

Правая мини-карта QTextBrowser: сэмплы блоков + видимая полоса + прыжок.

#### Метод `__init__(self, browser, parent=None)`

#### Метод `_doc_height(self) -> float`

#### Метод `_heading_level(self, block, base_pt: float) -> int`

Уровень заголовка блока: по headingLevel формата, иначе по крупному шрифту.

#### Метод `paintEvent(self, event)`

#### Метод `_jump(self, y: float) -> None`

#### Метод `mousePressEvent(self, event)`

#### Метод `mouseMoveEvent(self, event)`

## `gui.widgets.dump_mcu_dialog`

> Модуль:
> Диалог параметров чтения прошивки (Flash / EEPROM / Lock / Fuse) с AVR через avrdude.

Константы модуля: `F_CPU_OPTIONS = [(1000000, '1 MHz (внутр. RC / 8)'), (4000000, '4 MHz'), (8000000, '8 MHz (Pr…`

### Класс `DumpMcuDialog(QDialog)`

Выбор платы, порта, МК, программатора, скорости (300..1 000 000) и опций дампа.

#### Метод `__init__(self, parent=None, default_mcu: str | None=None, avrdude_found: bool=True, default_board: str | None=None)`

#### Метод `_select_initial_board(self, default_board: str | None, default_mcu: str | None) -> None`

#### Метод `_set_baudrate(self, baud: int) -> None`

#### Метод `_set_fcpu(self, hz: int) -> None`

#### Метод `_on_board_changed(self) -> None`

#### Метод `_on_mcu_changed(self) -> None`

#### Метод `_update_hint_and_controls(self) -> None`

#### Метод `refresh_ports(self) -> None`

#### Метод `selected_port(self) -> str`

#### Метод `selected_baudrate(self) -> int`

#### Метод `get_params(self) -> dict`

#### Метод `_on_accept(self) -> None`

## `gui.widgets.firmware_diff_dialog`

> Модуль:
> Диалог бинарного diff прошивок и «вычитания пустого скетча» Arduino (Stage 6C).

Константы модуля: `_STATUS_LABELS = {'base_exact': 'Совпадает с базой', 'modified': 'Изменена', 'user_code': 'Пол…`

### Класс `FirmwareDiffDialog(QDialog)`

Сравнение двух прошивок по байтам и по функциям ASM.

#### Метод `__init__(self, *, target_bin_path: Optional[str | Path]=None, target_asm: str='', target_db: Optional[AnalysisDB]=None, sram_start: int=256, parent: Optional[QWidget]=None)`

#### Метод `_pick_file(self, target_edit: QLineEdit, flt: str) -> None`

#### Метод `run_diff(self) -> None`

#### Метод `_populate_fn_table(self) -> None`

#### Метод `_populate_bin_table(self) -> None`

#### Метод `_on_fn_dblclick(self, row: int, _col: int) -> None`

#### Метод `_on_bin_dblclick(self, row: int, _col: int) -> None`

#### Метод `_emit_apply(self) -> None`

## `gui.widgets.flash_mcu_dialog`

> Модуль:
> Диалог записи (прошивки) .HEX/.BIN во Flash AVR-плат через avrdude с проверкой бутлоадера.

### Класс `FlashMcuDialog(QDialog)`

Выбор файла прошивки, платы Arduino/AVR, порта, программатора и опций записи.

#### Метод `__init__(self, parent=None, *, default_mcu: str | None=None, default_board: str | None=None, avrdude_found: bool=True, candidates: list[tuple[str, Path]] | None=None, confirm_before_accept: bool=True)`

#### Метод `_browse_file(self) -> None`

#### Метод `_on_source_changed(self) -> None`

#### Метод `_select_initial_board(self, default_board: str | None, default_mcu: str | None) -> None`

#### Метод `_set_baudrate(self, baud: int) -> None`

#### Метод `_on_board_changed(self) -> None`

#### Метод `_on_mcu_changed(self) -> None`

#### Метод `_on_prog_changed(self) -> None`

#### Метод `_refresh_safety(self) -> None`

#### Метод `refresh_ports(self) -> None`

#### Метод `selected_port(self) -> str`

#### Метод `selected_baudrate(self) -> int`

#### Метод `get_params(self) -> dict`

#### Метод `_on_accept(self) -> None`

## `gui.widgets.git_widget`

> Модуль:
> Вкладка версионирования ASM/C++ кода проекта через локальный Git.

### Класс `DiffHighlighter(QSyntaxHighlighter)`

Подсветка unified diff (+ / - / @@ / заголовки).

#### Метод `__init__(self, document)`

#### Метод `highlightBlock(self, text: str) -> None`

### Класс `GitWidget(QWidget)`

UI для инициализации Git, коммитов, просмотра diff и отката файлов проекта.

#### Метод `__init__(self, parent=None)`

#### Метод `_setup_ui(self) -> None`

#### Метод `_set_repo_controls_enabled(self, enabled: bool) -> None`

#### Метод `set_tracker(self, tracker: Optional[ProjectGitTracker]) -> None`

#### Метод `refresh(self) -> None`

#### Метод `_on_init(self) -> None`

#### Метод `_on_commit(self) -> None`

#### Метод `_show_working_diff(self) -> None`

#### Метод `_on_commit_selected(self, current: Optional[QTreeWidgetItem], _prev) -> None`

#### Метод `_on_restore_file(self) -> None`

## `gui.widgets.git_window`

> Модуль:
> Отдельное немодальное окно Git проекта и встроенный безопасный Git-терминал.
>
> Git доступен независимо от режима AI (как в offline, так и с ИИ).
> Встроенный терминал запускает строго исполняемый файл `git` через `subprocess`
> без системной оболочки и блокирует команды, способные повредить `backup/`
> (Read-Only оригинал прошивки).

Константы модуля: `_GIT_CMD_TIMEOUT_SEC = 30`, `_BLOCKED_GLOBAL_FLAGS = ('--git-dir', '--work-tree', '--exec-path', '--upload-pack', '--receive-pack')`

### Функция `_win_creation_flags() -> int`

### Функция `parse_and_validate_git_command(raw_command: str) -> Tuple[Optional[List[str]], Optional[str]]`

Разбирает введённую пользователем строку в список аргументов для `git`. Принимает как `git status`, так и сокращённое `status`. Возвращает `(args, None)` или `(None, error_message)`.

### Функция `launch_external_terminal(project_dir: Path) -> Tuple[bool, str]`

Открывает внешний системный терминал (Windows Terminal / PowerShell / CMD / Linux) в папке проекта.

### Класс `_GitCmdWorker(QThread)`

#### Метод `__init__(self, git_exe: str, args: List[str], cwd: Path, parent=None)`

#### Метод `run(self) -> None`

### Класс `_HistoryLineEdit(QLineEdit)`

#### Метод `__init__(self, parent=None)`

#### Метод `push(self, cmd: str) -> None`

#### Метод `keyPressEvent(self, event: QKeyEvent) -> None`

### Класс `GitTerminalDialog(QDialog)`

Встроенный безопасный терминал Git для текущего каталога проекта.

#### Метод `__init__(self, project_dir: Optional[Path]=None, parent: Optional[QWidget]=None)`

#### Метод `set_project_dir(self, project_dir: Optional[Path]) -> None`

#### Метод `_clear_output(self) -> None`

#### Метод `_open_external(self) -> None`

#### Метод `_on_submit(self) -> None`

#### Метод `run_command(self, raw_command: str) -> None`

#### Метод `_on_finished(self, rc: int, stdout: str, stderr: str) -> None`

#### Метод `_cleanup(self) -> None`

### Класс `GitWindow(QDialog)`

Отдельное немодальное окно Git проекта с кнопкой вызова терминала.

#### Метод `__init__(self, parent: Optional[QWidget]=None)`

#### Метод `set_tracker(self, tracker: Optional[ProjectGitTracker]) -> None`

#### Метод `open_terminal(self) -> None`

#### Метод `open_external_terminal(self) -> None`

## `gui.widgets.graph_widget`

> Модуль:
> Интерактивный виджет графа вызовов (Call Graph) и CFG базовых блоков (Stage 6D).

### Класс `_GraphView(QGraphicsView)`

QGraphicsView с плавным масштабированием колёсиком мыши и перетаскиванием.

#### Метод `__init__(self, scene: QGraphicsScene, parent: Optional[QWidget]=None)`

#### Метод `wheelEvent(self, event: QWheelEvent) -> None`

#### Метод `apply_zoom(self, factor: float) -> None`

#### Метод `reset_zoom(self) -> None`

### Класс `_NodeItem(QGraphicsRectItem)`

Интерактивный прямоугольный узел графа с двойным кликом.

#### Метод `__init__(self, node: GraphNode, on_activate, on_select)`

#### Метод `mousePressEvent(self, event) -> None`

#### Метод `mouseDoubleClickEvent(self, event) -> None`

### Класс `GraphWidget(QWidget)`

Панель интерактивного графа вызовов (Call Graph) и CFG функции.

#### Метод `__init__(self, parent: Optional[QWidget]=None, *, theme_name: str='dark')`

#### Метод `apply_theme(self, theme_name: str) -> None`

#### Метод `set_data(self, db: Optional[AnalysisDB], raw_asm: str) -> None`

#### Метод `showEvent(self, event) -> None`

#### Метод `_refresh_data(self) -> None`

#### Метод `show_function_cfg(self, func_name_or_addr: str) -> None`

Переключает виджет в режим CFG для указанной функции.

#### Метод `_populate_func_combo(self) -> None`

#### Метод `_rebuild_and_render(self) -> None`

#### Метод `_ir_program(self)`

IR-программа для IR-режимов графа (кэш по ASM+MCU).

#### Метод `_on_controls_changed(self) -> None`

#### Метод `_ir_graph(self, mode: str, target: str) -> GraphData`

IR-режимы из IR-программы; пустой граф с честным статусом при недоступности.

#### Метод `_role_border_color(self, role: str) -> str`

#### Метод `_render_graph(self, gd: GraphData) -> None`

#### Метод `_edge_pen(self, ed: GraphEdge, *, highlighted: bool) -> QPen`

#### Метод `_compute_edge_routes(self, gd: GraphData) -> list`

Маршруты всех рёбер под прямым углом, по одному на ребро gd.edges (None — ребро с отсутствующим узлом): (points, tip, angle).

#### Метод `focus_selected(self) -> None`

#### Метод `_select_node(self, node_id: str) -> None`

#### Метод `_activate_addr(self, addr_hex: str) -> None`

#### Метод `fit_graph(self) -> None`

#### Метод `export_dot(self) -> None`

#### Метод `export_png(self) -> None`

## `gui.widgets.help_dialog`

> Модуль:
> Диалог справки: руководство и вся документация из docs/ по вкладкам.
>
> Первая вкладка — MANUAL.md («Руководство пользователя»), вторая — краткая
> встроенная справка (HELP_HTML), далее — остальные документы каталога docs/
> (MODULE_REFERENCE.md и пр.). Документы рендерятся лениво при первом открытии
> вкладки (MODULE_REFERENCE.md велик), ссылки .md внутри текста переключают
> вкладки, http(s) уходят во внешний браузер. Справа от текста каждого
> документа — мини-карта (DocsOverview, аналог карты кода редактора):
> длинные документы по ней листаются щелчком/перетаскиванием.

Константы модуля: `HELP_HTML = '\n<h2>Руководство пользователя MCU Reconstruction IDE</h2>\n<p>Комплекс для …`

### Функция `_tab_label(title: str) -> str`

### Класс `HelpDialog(QDialog)`

#### Метод `__init__(self, parent=None, initial_doc: Optional[str]=None)`

initial_doc — имя файла из docs/ (например, MODULE_REFERENCE.md), вкладку которого открыть сразу; по умолчанию — руководство (MANUAL.md).

#### Метод `_make_doc_page(self, browser: QTextBrowser) -> QWidget`

Страница вкладки справки: текст документа + мини-карта справа.

#### Метод `current_browser(self) -> Optional[QTextBrowser]`

#### Метод `_find_in_current(self) -> None`

#### Метод `_open_docs_folder(self) -> None`

#### Метод `_ensure_loaded(self) -> None`

#### Метод `_on_anchor_clicked(self, url: QUrl) -> None`

## `gui.widgets.hex_entropy_widget`

> Модуль:
> Hex-просмотрщик прошивки с постраничной навигацией и интерактивной картой энтропии.

### Функция `_entropy_color(entropy: float) -> QColor`

### Класс `EntropyBarWidget(QWidget)`

Интерактивная полоса энтропии Шеннона по блокам выбранного сегмента.

#### Метод `__init__(self, parent=None)`

#### Метод `set_blocks(self, blocks: List[EntropyBlock], axis_start: int=0, axis_end: Optional[int]=None) -> None`

Блоки в абсолютной адресной оси [axis_start, axis_end).

#### Метод `axis_span(self) -> int`

#### Метод `x_of_address(self, address: int) -> float`

#### Метод `set_cursor_address(self, address: Optional[int]) -> None`

#### Метод `_block_at_x(self, x: float) -> Optional[EntropyBlock]`

#### Метод `paintEvent(self, _event) -> None`

#### Метод `mousePressEvent(self, event) -> None`

#### Метод `event(self, ev) -> bool`

### Класс `HexEntropyWidget(QWidget)`

Панель Hex-просмотра (постраничная) + карта энтропии по сегментам.

#### Метод `__init__(self, parent=None)`

#### Метод `_setup_ui(self) -> None`

#### Метод `set_inspector(self, inspector: Optional[BinaryInspector], axis_end: Optional[int]=None) -> None`

#### Метод `_on_segment_changed(self, idx: int) -> None`

#### Метод `_on_page_size_changed(self) -> None`

#### Метод `_step_page(self, delta: int) -> None`

#### Метод `_on_goto_clicked(self) -> None`

#### Метод `goto_address(self, address: int) -> bool`

#### Метод `_render_page(self, highlight_addr: Optional[int]=None) -> None`

## `gui.widgets.problems_dock`

> Модуль:
> Док «Проблемы»: список диагностик компилятора/анализа по вариантам.
>
> Заполняется из `WorkerResultsMixin._apply_variant_diagnostics` (те же
> диагностики, что подсвечиваются в редакторах). Двойной клик или Enter по
> строке испускает `goto_requested(variant, line)` — переход по вкладкам
> выполняет главное окно. Правка текста в редакторе чистит записи его
> варианта (сигнал `CodeEditor.diagnostics_cleared`), чтобы панель не
> показывала устаревшие проблемы прежнего текста.

Константы модуля: `_SEVERITY_RANK = {'error': 3, 'fatal error': 3, 'note': 1, 'warning': 2}`

### Функция `_normalize_variant(variant: str) -> str`

### Класс `ProblemsDockWidget(QDockWidget)`

Список диагностик с переходом к строке по двойному клику.

#### Метод `__init__(self, parent: Optional[QWidget]=None)`

#### Метод `set_variant_diagnostics(self, variant: str, diagnostics) -> None`

Заменить диагностики одного варианта (пустой список — убрать).

#### Метод `clear_variant(self, variant: str) -> None`

#### Метод `clear_all(self) -> None`

#### Метод `diagnostics_count(self) -> int`

#### Метод `has_errors(self) -> bool`

#### Метод `retranslate_ui(self) -> None`

#### Метод `eventFilter(self, obj, event) -> bool`

#### Метод `_apply_header_labels(self) -> None`

#### Метод `_sort_items(self) -> None`

#### Метод `_rebuild(self) -> None`

#### Метод `_activate_row(self, row: int) -> None`

## `gui.widgets.project_files`

> Модуль:
> Дерево файлов проекта (реформа GUI): файлы открываются вкладками/документами.
>
> Dock слева; содержимое — файлы текущего проекта (исходники, артефакты
> конвейера и верификации). Двойной клик/Enter шлёт ``file_open_requested``;
> маршрутизацию (Arduino-источники vs документ-вкладка) делает владелец окна.

Константы модуля: `_SKIP_DIRS = {'.git', '.idea', '.mypy_cache', '.pytest_cache', '.venv', '.vscode', '__pyca…`, `_FILE_EXTS = {'.asm', '.c', '.cpp', '.csv', '.h', '.hex', '.hpp', '.ino', '.json', '.log',…`, `_MAX_DEPTH = 3`, `_MAX_FILES = 400`

### Класс `ProjectFilesDock(QDockWidget)`

Панель «Файлы проекта»: дерево каталогов проекта с открытием по сигналу.

#### Метод `__init__(self, parent=None)`

#### Метод `refresh_project_files(self, root) -> None`

Перестроить дерево по корню проекта (None — пустой проект).

#### Метод `_fill_dir(self, parent: QTreeWidgetItem, directory: Path, depth: int, counter: list) -> None`

#### Метод `_on_item_activated(self, item: QTreeWidgetItem, _column: int=0) -> None`

## `gui.widgets.serial_client`

> Модуль:
> Qt-клиент UART: QObject + фоновый поток чтения поверх core-транспорта.
>
> Публичный API и сигналы прежнего `core.terminal.serial_client.SerialClient`
> сохранены; сам транспорт (pyserial, цикл чтения) — чистый Python в
> `core.terminal.serial_transport` и тестируется без Qt.

### Класс `_SerialReaderWorker(QThread)`

Фоновый рабочий поток для непрерывного чтения байтов из порта.

#### Метод `__init__(self, ser_instance, parent=None)`

#### Метод `run(self)`

#### Метод `stop(self)`

### Класс `SerialClient(QObject)`

Клиент управления Serial-портом для UI.

#### Метод `__init__(self, parent=None)`

#### Метод `is_connected(self) -> bool`

#### Метод `list_available_ports(cls) -> List[str]`

Возвращает список доступных COM / tty портов.

#### Метод `open_port(self, config: SerialConfig) -> tuple[bool, str]`

Устанавливает соединение с COM-портом.

#### Метод `close_port(self) -> None`

Разрывает текущее соединение и останавливает рабочий поток чтения.

#### Метод `_handle_worker_error(self, err_msg: str) -> None`

Обрабатывает ошибку фонового чтения: закрывает порт и уведомляет UI.

#### Метод `send_bytes(self, payload: bytes) -> bool`

Отправляет массив сырых байт в открытый порт.

#### Метод `send_text(self, text: str, line_ending: str='\r\n', encoding: str='utf-8') -> bool`

Отправляет текстовую строку с переводом строки.

#### Метод `send_hex(self, hex_str: str) -> bool`

Парсит и отправляет HEX-строку (например, 'AA BB 01 FF' или '0xAA, 0xBB').

## `gui.widgets.serial_dock`

> Модуль:
> Интерактивный терминал Serial-порта (ASCII / Raw HEX)

### Класс `SerialDockWidget(QDockWidget)`

Панель терминала UART/Serial с поддержкой HEX и ASCII.

#### Метод `__init__(self, parent=None, theme_name: str='dark')`

#### Метод `_setup_ui(self)`

#### Метод `apply_theme(self, theme_name: str='dark') -> None`

#### Метод `retranslate_ui(self) -> None`

#### Метод `set_default_baudrate(self, baudrate: int) -> None`

#### Метод `refresh_ports(self)`

Сканирование доступных COM-портов в системе.

#### Метод `toggle_connection(self)`

Подключение / отключение от выбранного порта.

#### Метод `io_test_lines(self) -> list[str]`

#### Метод `clear_io_test_lines(self) -> None`

#### Метод `queue_io_test_line(self) -> None`

Draft a terminal command for the managed runner, never physical TX.

#### Метод `send_data(self)`

Отправка данных (ASCII строка или HEX массив).

#### Метод `shutdown(self) -> None`

Безопасно закрывает порт и останавливает фоновый поток при выходе.

#### Метод `_on_connection_changed(self, connected: bool)`

#### Метод `_on_data_received(self, data: bytes)`

#### Метод `_on_error(self, err_msg: str)`

#### Метод `_append_log(self, text: str, color: str | None=None)`

#### Метод `clear_terminal(self)`

## `gui.widgets.settings_dialog`

### Класс `_RizinInstallWorker(QThread)`

#### Метод `__init__(self, with_ghidra: bool=True, parent=None)`

#### Метод `request_cancel(self) -> None`

#### Метод `run(self) -> None`

### Класс `SettingsDialog(QDialog)`

#### Метод `__init__(self, parent=None)`

#### Метод `_check_rizin_status(self) -> None`

#### Метод `_install_rizin(self) -> None`

#### Метод `_browse_dir(self, line_edit: QLineEdit)`

#### Метод `_browse_file(self, line_edit: QLineEdit, tool_label: str)`

#### Метод `_selected_baudrate(self) -> int`

#### Метод `save_and_close(self)`

## `gui.widgets.strings_widget`

> Модуль:
> Вкладка просмотра строк прошивки (ASCII и UTF-16) с фильтрацией и переходом в Hex.

### Класс `StringsWidget(QWidget)`

#### Метод `__init__(self, parent=None)`

#### Метод `_setup_ui(self) -> None`

#### Метод `set_inspector(self, inspector: Optional[BinaryInspector]) -> None`

#### Метод `_reload_strings(self) -> None`

#### Метод `_apply_filter(self) -> None`

#### Метод `strings_text(self) -> str`

Текстовое представление всех извлечённых строк (формат strings.txt): ``0x0A3F ascii 12 .text "..."`` — одна строка на запись.

#### Метод `load_strings_text(self, text: str) -> None`

Загрузить строки из файла strings.txt (обратный разбор строк формата :meth:`strings_text`); инспектор при этом не нужен.

#### Метод `_on_double_click(self, item: QTreeWidgetItem, _col: int) -> None`

#### Метод `_copy_selected(self) -> None`

## `gui.widgets.terminal_dock`

> Модуль:
> Встроенный терминал командной строки (IDE): QProcess, без PTY.
>
> Запускает системную оболочку пользователя (pwsh/powershell/cmd на Windows,
> $SHELL/bash/sh на POSIX) в каталоге проекта. Это не PTY: приглашение и
> интерактивные программы могут работать ограниченно — для скриптов и команд
> одной строкой достаточно. Процесс — единственный ребёнок дока; закрытие
> дока/окна убивает оболочку. Никакого shell=True со склейкой строк: одна
> программа + фиксированные аргументы.
>
> Кодировки (Windows): русская консоль по умолчанию — OEM CP866, и наивное
> чтение её вывода как UTF-8 даёт кашу в баннере и выводе. Поэтому PowerShell
> стартует с явной UTF-8-инициализацией консоли, cmd — с `chcp 65001`, а
> вывод дополнительно декодируется с fallback'ом UTF-8 → CP866 → CP1251.

### Функция `default_shell() -> tuple[str, list[str]]`

(программа, аргументы) системной оболочки пользователя.

### Функция `decode_terminal_output(data: bytes) -> str`

Декодировать вывод оболочки: строгий UTF-8 (PowerShell после UTF-8- инициализации, современные инструменты), затем OEM CP866 и CP1251 (русская Windows-консоль по умолчанию), в конце — UTF-8 с заменой.

### Класс `TerminalDockWidget(QDockWidget)`

Док встроенного терминала: вывод + строка ввода + Start/Stop/Clear.

#### Метод `__init__(self, parent: Optional[QWidget]=None, theme_name: str='dark')`

#### Метод `set_working_directory(self, path: Optional[Path]) -> None`

#### Метод `is_running(self) -> bool`

#### Метод `start_shell(self) -> None`

#### Метод `stop_shell(self) -> None`

#### Метод `closeEvent(self, event) -> None`

#### Метод `_send_input(self) -> None`

#### Метод `_on_output(self) -> None`

#### Метод `_on_finished(self, exit_code: int, _status) -> None`

#### Метод `_on_error(self, _error) -> None`

## `gui.widgets.xrefs_dialog`

> Модуль:
> Диалог просмотра перекрёстных ссылок (Xrefs) с переходом по двойному клику.

Константы модуля: `_KIND_LABELS = {'call': 'вызов (call)', 'data': 'ссылка (data)', 'jump': 'переход (jump)', '…`

### Класс `XrefsDialog(QDialog)`

Показывает входящие Xrefs для адреса / функции / переменной.

#### Метод `__init__(self, title_label: str, target_addr: str, xrefs: List[Dict[str, Any]], parent: Optional[QWidget]=None)`

#### Метод `_on_jump(self) -> None`

## `gui.widgets.xrefs_panel`

> Модуль:
> Постоянная вкладка перекрёстных ссылок (Xrefs) с поиском и фильтрацией (Stage 6D).

Константы модуля: `_MAX_VISIBLE_ROWS = 4000`

### Класс `XrefsPanelWidget(QWidget)`

Постоянная панель просмотра, фильтрации и навигации по всем Xrefs.

#### Метод `__init__(self, parent: Optional[QWidget]=None, *, theme_name: str='dark')`

#### Метод `apply_theme(self, theme_name: str) -> None`

#### Метод `set_xrefs(self, xrefs_map: Dict[str, List[Dict[str, Any]]], name_resolver: Optional[Callable[[str], str]]=None) -> None`

#### Метод `focus_on_target(self, target_addr: str) -> None`

#### Метод `clear_filter(self) -> None`

#### Метод `_rebuild_tree(self) -> None`

#### Метод `_on_double_click(self, item: QTreeWidgetItem, _col: int) -> None`

#### Метод `_on_context_menu(self, pos: QPoint) -> None`

## `gui.worker_results`

> Модуль:
> Обработка результатов фоновых задач PipelineWorker в MainWindow.

### Класс `WorkerResultsMixin`

Обработка результатов фоновых задач PipelineWorker в MainWindow.

#### Метод `_current_variant_if_any(self)`

(variant, editor) текущей вкладки, если миксин собран полностью.

#### Метод `_refresh_project_files_if_any(self) -> None`

Обновить дерево файлов проекта после сборки — новые HEX видны сразу.

#### Метод `_variant_editor(self, variant: str)`

Редактор варианта для подсветки/перехода.

#### Метод `_apply_variant_diagnostics(self, variant: str, diagnostics) -> None`

Подсветка проблем компилятора в редакторе соответствующего варианта + те же диагностики в док «Проблемы».

#### Метод `_goto_problem(self, variant: str, line: int) -> None`

Переход из дока «Проблемы» к строке варианта.

#### Метод `_register_built_hex(self, hex_path, *, generator: str, variant: str='') -> None`

Регистрация собранного GUI-действием HEX в реестре проекта.

#### Метод `_connect_problems_editor_signals(self) -> None`

Правка текста редактора чистит его диагностики в доке «Проблемы».

#### Метод `_show_build_all_dialog(self, report: dict) -> None`

#### Метод `_show_run_dialog(self, res: dict) -> None`

#### Метод `_show_profiler_dialog(self, execution: dict) -> None`

#### Метод `_cpp_backup_hint(self, tag: str) -> str`

Что случится с текущим C++ при замене (для диалога подтверждения).

#### Метод `_main_cpp_editor(self)`

Главная рабочая поверхность C++ (heuristic-пул после удаления legacy-страницы); фолбэк для голых экземпляров в тестах.

#### Метод `_backup_cpp_before_replace(self, new_code: str, tag: str='ai') -> str | None`

Сохраняет текущий C++ перед заменой.

#### Метод `_on_worker_finished(self, data: dict)`

#### Метод `_on_worker_error(self, err_msg: str)`

## `main`

### Функция `main()`

## `tools.build_signature_corpus`

> Модуль:
> Пакетное наращивание базы сигнатур: корпус учебных скетчей -> ELF -> правила.
>
> Без `--compile` только генерирует скетчи каталога (`core.analysis.signature_corpus`)
> в выходной каталог с манифестом. С `--compile` дополнительно собирает каждый
> скетч офлайн через arduino-cli (локально, без сети), извлекает сигнатуры из
> готовых ELF (`core.analysis.signature_extractor`) и сливает их в пользовательскую
> базу `config/signatures_custom.json` (или `--db`), откуда GUI подхватывает их
> при старте. Функции популярных библиотек добавляются внешним каталогом:
> `--catalog extra.json` (записи вида {"id", "title", "body", "includes",
> "globals", "targets"}).
>
> Примеры:
>   python tools/build_signature_corpus.py --out corpus
>   python tools/build_signature_corpus.py --out corpus --compile --board uno_r3
>   python tools/build_signature_corpus.py --out corpus --compile --only millis,memcpy_probe
>
> Коды возврата: 0 — всё собралось (или только генерация); 1 — были ошибки
> компиляции отдельных скетчей; 2 — нет arduino-cli/неизвестная плата.

### Функция `_disassemble_objdump(sections, mcu_type: str) -> str`

Дизассемблер ELF-секций для экстрактора: avr-objdump по временным .bin.

### Функция `_select_entries(args) -> tuple[CorpusEntry, ...]`

### Функция `build_parser() -> argparse.ArgumentParser`

### Функция `main(argv: list[str] | None=None) -> int`

## `tools.compare_simulide_pair`

> Модуль:
> Run a generic two-HEX SimulIDE scenario; never conflate test errors with mismatch.
>
> A mismatch is a completed comparison, NOT a PASS. An incomplete capture or
> transport/runner error is NOT_VERIFIED. Distinct file SHA alone does not imply
> distinct loaded Flash. Neither outcome establishes universal equivalence.

### Функция `_loaded_flash_fingerprint(path: Path) -> str`

Hash addressed non-erased bytes, not Intel HEX record serialization.

### Функция `compare(runner: Path, circuit: Path, circ_id: str, mcu: str, original: Path, candidate: Path, scenario: Path, output: Path, *, timeout_s: int=120) -> dict`

### Функция `main() -> int`

## `tools.gen_module_docs`

> Модуль:
> Генератор справочника модулей (docs/MODULE_REFERENCE.md).
>
> Проходит AST по main.py, core/, gui/ и tools/ и собирает детерминированный
> Markdown: по каждому модулю — докстринг модуля, константы верхнего уровня,
> классы с методами и функции с сигнатурами и первыми абзацами докстрингов.
> Без дат и абсолютных путей: вывод байт-в-байт воспроизводим.
>
> Использование:
>     python tools/gen_module_docs.py            # переписать docs/MODULE_REFERENCE.md
>     python tools/gen_module_docs.py --check    # только проверить свежесть (CI)
>     python tools/gen_module_docs.py --out PATH # записать в другой файл

Константы модуля: `SCAN_DIRS = ('core', 'gui', 'tools')`, `SCAN_FILES = ('main.py',)`, `_MAX_MODULE_DOC_LINES = 40`, `_MAX_DOC_CHARS = 600`

### Функция `_doc_first_paragraph(node: ast.AST) -> str`

### Функция `_signature(node) -> str`

### Функция `_stable_repr(value) -> str`

repr литерала без зависимости от порядка хэшей (PYTHONHASHSEED).

### Функция `_literal_name_value(node) -> tuple[str, str] | None`

(ИМЯ, литерал) для UPPER_CASE констант верхнего уровня, иначе None.

### Функция `_render_function(node, out: list[str], *, heading: str) -> None`

### Функция `_render_class(node: ast.ClassDef, out: list[str]) -> None`

### Функция `render_module(rel_path: str, source: str) -> list[str]`

### Функция `collect_sources() -> list[tuple[str, str]]`

[(путь_от_корня_с_точками, исходник)] по всему дереву приложения.

### Функция `generate() -> str`

### Функция `main(argv: list[str] | None=None) -> int`

## `tools.install_rizin`

> Модуль:
> Безопасный установщик Rizin и плагина rz-ghidra для MCU Reconstruction IDE.
>
> Почему Rizin + rz-ghidra не ставятся через pip:
> это нативные C/C++ бинарники (без Java). На Windows официальный архив
> `rizinorg/cutter` содержит согласованную по ABI сборку `rizin.exe`,
> `core_ghidra.dll` и файлы спецификаций `rz_ghidra_sleigh` (включая `avr8.sla`),
> поэтому компиляция из исходников не требуется.
>
> Примеры запуска:
>     python tools/install_rizin.py                 # Windows: Rizin + rz-ghidra (~134 МБ)
>     python tools/install_rizin.py --rizin-only    # Windows: только Rizin CLI (~12 МБ)
>     python tools/install_rizin.py --check         # проверить текущую установку
>     python tools/install_rizin.py --dest D:\tools\rizin

Константы модуля: `RIZIN_VERSION = 'v0.9.1'`, `CUTTER_VERSION = 'v2.5.0'`

### Функция `select_artifact(*, with_ghidra: bool=True, sys_platform: Optional[str]=None, machine: Optional[str]=None) -> dict[str, str]`

Подбирает официальный архив под ОС и архитектуру.

### Функция `_safe_extract_zip(archive_path: Path, dest_dir: Path) -> None`

Безопасная распаковка ZIP с защитой от Zip-Slip (path traversal).

### Функция `_safe_extract_tar(archive_path: Path, dest_dir: Path) -> None`

Безопасная распаковка tar.xz с защитой от Tar-Slip и симлинков.

### Функция `_locate_rizin_exe(dest_dir: Path) -> Optional[Path]`

### Функция `_check_installed_exe(exe: Path) -> dict[str, Any]`

### Функция `_download_file(url: str, target: Path, progress_cb: Optional[Callable[[str, int, int], None]]=None, cancel_check: Optional[Callable[[], bool]]=None) -> None`

### Функция `install_rizin(dest_dir: Optional[Path]=None, *, with_ghidra: bool=True, save_config: bool=True, progress_cb: Optional[Callable[[str, int, int], None]]=None, cancel_check: Optional[Callable[[], bool]]=None) -> dict[str, Any]`

Скачивает и распаковывает Rizin (+ rz-ghidra на Windows) в каталог утилит.

### Функция `main(argv: Optional[list[str]]=None) -> int`

## `tools.measure_uart_response_window`

> Модуль:
> Locate one explicit UART response fragment inside an attested command window.
>
> The caller must first attest the complete serial timestamp trace to its HEX,
> runner, circuit and input schedule. A fragment's time is an observed TX
> boundary, not application parser entry or a complete response comparison.

### Функция `response_window(raw: bytes, times_ps: list[int], fragment: bytes, start_ps: int, end_ps: int) -> dict`

## `tools.probe_avr_post_startup`

> Модуль:
> Build a shared terminal schedule *after observed startup*, not a boot deadline.
>
> RXEN0 proves only the UART receiver is enabled. A fixture-provided, observed
> TX marker supplies an additional application-level boundary; neither proves
> that all peripherals or application features are ready. Never infer a marker
> from firmware names or turn this into a generic readiness API.

### Функция `post_startup_plan(*, base: dict, observations: list[dict], marker: bytes, margin_s: float, commands: list[str], gap_s: float, tail_s: float) -> tuple[dict, dict]`

Use fully attested two-HEX observations, all for the same circuit/runner.

### Функция `attested_plan(*, runner: Path, circuit: Path, original: Path, comparisons: list[tuple[Path, Path, Path]], base: dict, marker: bytes, margin_s: float, commands: list[str], gap_s: float, tail_s: float) -> tuple[dict, dict]`

## `tools.reconstruct`

> Модуль:
> Headless последовательная реконструкция: ASM/HEX -> evidence -> скетч -> отчёт.
>
> Примеры:
>   python tools/reconstruct.py --asm firmware.asm --mcu atmega328p       --board uno_r3 --project-dir workspace/demo --build-sketch
>
>   python tools/reconstruct.py --hex firmware.hex --mcu atmega2560       --board mega_2560 --project-dir workspace/mega
>
> HEX дизассемблируется штатным AVR-бэкендом (нужен avr-objdump); ASM берётся
> как есть. Ни одна команда не ходит в сеть: сборка скетча — только локальный
> arduino-cli с заранее установленным ядром.

### Функция `main(argv: list[str] | None=None) -> int`

## `tools.summarize_simulide_baseline`

> Модуль:
> Compact, fail-closed provenance and measurements for generic two-HEX runs.
>
> No count of matching UART bytes is a firmware equivalence claim. Missing
> attestation is NOT_VERIFIED, never zero. Keep full traces in their reports.

### Класс `BaselineError(ValueError)`

### Функция `digest(path: Path) -> str`

### Функция `summarize_run(*, runner: Path, circuit: Path, original: Path, candidate: Path, scenario: Path, manifest: Path) -> dict`

### Функция `write_summary(*, runner: Path, circuit: Path, specs: list[dict], output: Path, provenance: dict | None=None) -> dict`

## `tools.verify_arduino_sketch`

> Модуль:
> Верификация пары HEX в SimulIDE по evidence-сценарию.
>
> Оборачивает `core.emulator.simulide_sketch_verify.verify_sketch_pair`:
> сценарий строится только из evidence + конкретной схемы пользователя
> (каналы — доказанные OUTPUT-пины, присутствующие в схеме; UART — только
> при доказанном Serial.begin). Отчёт пишется в
> `<output-dir>/sketch_verify_report.json`; при заданном `--project-dir`
> вердикт регистрируется в `artifacts.json` проекта (повторная проверка
> после правки HEX даст STALE через ArtifactRegistry).
>
> Коды возврата: 0 — PASS; 1 — FAIL или NOT_VERIFIED (верификация
> выполнена, пара не подтверждена); 2 — ошибка входа (нет файлов,
> невалидный evidence, MCU отсутствует в схеме).

### Функция `build_parser() -> argparse.ArgumentParser`

### Функция `main(argv: list[str] | None=None) -> int`

## `tools.verify_terminal_draft`

> Модуль:
> Run typed terminal lines only after a separately observed startup boundary.
>
> This is a selected-circuit, selected-marker diagnostic, not a universal
> readiness detector or proof of full firmware equivalence. The physical COM
> port is never opened. Each baseline and final run uses two distinct HEXs.

### Функция `attest_final_startup(report: dict, marker: bytes, first_input_ps: int) -> dict`

Recheck observed startup in the fresh replay, not only the baseline runs.

### Функция `verify_terminal_draft(*, runner: Path, circuit: Path, circ_id: str, mcu: str, original: Path, candidate: Path, base: dict, commands: list[str], marker: str, output: Path, margin_s: float=0.02, gap_s: float=0.2, tail_s: float=0.35, response_fragments: list[str] | None=None) -> dict`

Fail closed if the explicitly chosen marker is not seen before input.
