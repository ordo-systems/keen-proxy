package engine

import (
	"bufio"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sing-box writes to a /dev/fd/N pipe so the daemon can collect system logs
// without creating log files on storage.
func TestLogOutputPipe(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer w.Close()
	lines := make(chan string, 10)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	e := Engine{LogOutput: PipeLogPath(w.Fd())}
	_, err = e.Apply([]byte(`{"log":{"level":"info","timestamp":true},"outbounds":[{"type":"direct","tag":"direct"}]}`))
	require.NoError(t, err)
	defer e.Close()
	select {
	case l := <-lines:
		assert.Contains(t, l, "INFO", "log line: %q", l)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "sing-box wrote nothing to the channel")
	}
}
