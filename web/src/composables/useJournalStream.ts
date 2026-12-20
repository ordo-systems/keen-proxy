import { ref, type Ref } from 'vue'
import type { JournalStream } from '../types.ts'

// A reconnecting EventSource needs no intervention; a closed one needs a new subscription.
export function useJournalStream(
  open: () => JournalStream,
  live: Readonly<Ref<boolean>>,
  reconcile: (loadNow: boolean) => void,
  receive: (event: MessageEvent) => void,
) {
  const streamState = ref<'connecting' | 'open' | 'closed'>('connecting')
  let source: JournalStream | undefined

  function disconnect() {
    source?.close()
    source = undefined
  }

  function connect(newJournal = false) {
    disconnect()
    streamState.value = 'connecting'
    const stream = open()
    source = stream
    stream.onopen = () => {
      if (source !== stream) return
      streamState.value = 'open'
      // A different journal needs a snapshot even when updates are paused.
      reconcile(newJournal || live.value)
      newJournal = false
    }
    stream.onerror = () => {
      if (source !== stream) return
      streamState.value = stream.readyState === stream.CLOSED ? 'closed' : 'connecting'
    }
    stream.onmessage = event => {
      if (source === stream) receive(event)
    }
  }

  return { streamState, connect, disconnect }
}
