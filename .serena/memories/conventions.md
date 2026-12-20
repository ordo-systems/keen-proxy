# Conventions
- Internal Go packages are layered under internal/{api,demo,testutil} and internal/{domain,runtime,protocols,platform}/...; model (internal/domain/model) fields use matching yaml/json names, Defaults + Validate, and aggregate configuration errors. Validate before Compile (which contains mustPort).
- model is the source of truth. Schema changes require matching web/src/types.ts, examples, demo API, compiler, and tests.
- internal/runtime/compile is a pure deterministic transformation; runtime effects belong in internal/runtime/{daemon,engine} and internal/platform/netfilter.
- Use English for source, runtime messages, and shared memories. Preserve translations in the localization resources. Use gofmt, slog, %w error wrapping, testify (`require` for fatal prerequisites on the test goroutine, `assert` for independent checks and spawned goroutines), table cases, and dependency interfaces.
- Vue SFC with TypeScript; shared draft store without Pinia. All screens edit one configuration; Apply submits it whole. Do not bypass this with separate saves.
- UI RU/EN in web/src/locales; use computed translated option lists and t from i18n.ts outside components.
- Follow the scoped ub-mode and risk-based verification rules in AGENTS.md; quality tools are not mandatory for every change. Preserve existing uncommitted work.
