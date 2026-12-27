import assert from 'node:assert/strict'
import { test } from 'node:test'
import { copyToClipboard } from '../src/utils/clipboard.ts'

interface FakeTextarea {
  value: string
  style: Record<string, string>
  attrs: Record<string, string>
  selected: boolean
  selectionRange: [number, number] | null
  setAttribute(name: string, value: string): void
  select(): void
  setSelectionRange(start: number, end: number): void
}

interface FakeActiveElement {
  isConnected: boolean
  focusCalls: Array<FocusOptions | undefined>
  focus(options?: FocusOptions): void
}

function makeFakeDOM(
  execResult: boolean | Error | 'missing',
  activeElement: FakeActiveElement | null = null,
) {
  const appended: FakeTextarea[] = []
  const removed: FakeTextarea[] = []
  const execCalls: string[] = []
  const stateAtExec: Array<{
    attached: boolean
    value: string
    selected: boolean
    selectionRange: [number, number] | null
  }> = []
  let created: FakeTextarea | null = null

  const doc: Record<string, unknown> = {
    activeElement,
    body: {
      appendChild(node: FakeTextarea) {
        appended.push(node)
        return node
      },
      removeChild(node: FakeTextarea) {
        removed.push(node)
        return node
      },
    },
    createElement(tag: string) {
      assert.equal(tag, 'textarea')
      created = {
        value: '',
        style: {},
        attrs: {},
        selected: false,
        selectionRange: null,
        setAttribute(name: string, value: string) {
          this.attrs[name] = value
        },
        select() {
          this.selected = true
        },
        setSelectionRange(start: number, end: number) {
          this.selectionRange = [start, end]
        },
      }
      return created
    },
  }

  if (execResult !== 'missing') {
    doc.execCommand = (cmd: string) => {
      execCalls.push(cmd)
      stateAtExec.push({
        attached: created !== null && appended.includes(created) && !removed.includes(created),
        value: created?.value ?? '',
        selected: created?.selected ?? false,
        selectionRange: created?.selectionRange ?? null,
      })
      if (execResult instanceof Error) throw execResult
      return execResult
    }
  }

  return {
    doc,
    appended,
    removed,
    execCalls,
    stateAtExec,
    get created() {
      return created
    },
  }
}

async function withGlobals(
  overrides: { navigator?: unknown; document?: unknown },
  fn: () => Promise<void>,
) {
  const prevNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
  const prevDoc = Object.getOwnPropertyDescriptor(globalThis, 'document')
  if ('navigator' in overrides) {
    Object.defineProperty(globalThis, 'navigator', {
      value: overrides.navigator,
      configurable: true,
      writable: true,
    })
  }
  if ('document' in overrides) {
    Object.defineProperty(globalThis, 'document', {
      value: overrides.document,
      configurable: true,
      writable: true,
    })
  }
  try {
    await fn()
  } finally {
    if (prevNav) Object.defineProperty(globalThis, 'navigator', prevNav)
    else delete (globalThis as Record<string, unknown>).navigator
    if (prevDoc) Object.defineProperty(globalThis, 'document', prevDoc)
    else delete (globalThis as Record<string, unknown>).document
  }
}

test('copyToClipboard uses navigator.clipboard.writeText when available', async () => {
  const written: string[] = []
  const fake = makeFakeDOM(true)

  await withGlobals(
    {
      navigator: {
        clipboard: {
          writeText: async (text: string) => {
            written.push(text)
          },
        },
      },
      document: fake.doc,
    },
    async () => {
      const ok = await copyToClipboard('journal line 1')
      assert.equal(ok, true)
    },
  )

  assert.deepEqual(written, ['journal line 1'])
  assert.deepEqual(fake.execCalls, [])
  assert.equal(fake.appended.length, 0)
})

test('copyToClipboard falls back to execCommand when navigator.clipboard is unavailable (HTTP) and restores focus', async () => {
  const button: FakeActiveElement = {
    isConnected: true,
    focusCalls: [],
    focus(options?: FocusOptions) {
      this.focusCalls.push(options)
    },
  }
  const fake = makeFakeDOM(true, button)

  await withGlobals(
    {
      navigator: {},
      document: fake.doc,
    },
    async () => {
      const ok = await copyToClipboard('http router line')
      assert.equal(ok, true)
    },
  )

  assert.deepEqual(fake.execCalls, ['copy'])
  assert.deepEqual(fake.stateAtExec, [
    {
      attached: true,
      value: 'http router line',
      selected: true,
      selectionRange: [0, 'http router line'.length],
    },
  ])
  assert.equal(fake.created?.attrs.readonly, '')
  assert.equal(fake.appended.length, 1)
  assert.equal(fake.removed.length, 1)
  assert.equal(fake.removed[0], fake.appended[0])
  assert.deepEqual(button.focusCalls, [{ preventScroll: true }])
})

test('copyToClipboard falls back to execCommand when navigator.clipboard.writeText rejects', async () => {
  const fake = makeFakeDOM(true)

  await withGlobals(
    {
      navigator: {
        clipboard: {
          writeText: async () => {
            throw new Error('NotAllowedError')
          },
        },
      },
      document: fake.doc,
    },
    async () => {
      const ok = await copyToClipboard('fallback after reject')
      assert.equal(ok, true)
    },
  )

  assert.deepEqual(fake.stateAtExec, [
    {
      attached: true,
      value: 'fallback after reject',
      selected: true,
      selectionRange: [0, 'fallback after reject'.length],
    },
  ])
  assert.equal(fake.removed.length, 1)
})

test('copyToClipboard returns false and cleans up textarea when execCommand fails, throws, or is missing', async () => {
  const fakeFalse = makeFakeDOM(false)
  await withGlobals({ navigator: {}, document: fakeFalse.doc }, async () => {
    assert.equal(await copyToClipboard('denied'), false)
  })
  assert.equal(fakeFalse.appended.length, 1)
  assert.equal(fakeFalse.removed.length, 1)

  const fakeThrow = makeFakeDOM(new Error('execCommand failed'))
  await withGlobals({ navigator: {}, document: fakeThrow.doc }, async () => {
    assert.equal(await copyToClipboard('exploded'), false)
  })
  assert.equal(fakeThrow.appended.length, 1)
  assert.equal(fakeThrow.removed.length, 1)

  const fakeMissing = makeFakeDOM('missing')
  await withGlobals({ navigator: {}, document: fakeMissing.doc }, async () => {
    assert.equal(await copyToClipboard('missing execCommand'), false)
  })
  assert.equal(fakeMissing.appended.length, 1)
  assert.equal(fakeMissing.removed.length, 1)
})

test('copyToClipboard returns false when neither Clipboard API nor document.body is available', async () => {
  await withGlobals({ navigator: undefined, document: undefined }, async () => {
    assert.equal(await copyToClipboard('no dom'), false)
  })
})
