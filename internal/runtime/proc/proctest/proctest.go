// Copyright 2026 The agentctl Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package proctest tells a test whether this platform can observe processes.
//
// Off macOS every lookup in package proc refuses with
// *proc.UnsupportedPlatformError, and the code built on it fails closed: a
// lock holder is not shown alive, a writer is never called gone, a child is
// not registered for a signal. A test of that code asserts the observed
// result where processes are observable and the refusal elsewhere, and asks
// this package which of the two applies.
package proctest

import (
	"errors"
	"os"
	"testing"

	"github.com/zchee/agentctl/internal/runtime/proc"
)

// Observable reports whether proc.Lookup can describe a running process on
// this platform, by looking up the test binary itself. Only the platform
// refusal counts as "not observable": any other failure to look up this very
// process is a fault, not a platform gap, and fails the test.
func Observable(tb testing.TB) bool {
	tb.Helper()
	_, err := proc.Lookup(tb.Context(), os.Getpid())
	if unsupported, ok := errors.AsType[*proc.UnsupportedPlatformError](err); ok {
		tb.Logf("%v: the refusal is asserted in place of an observed process", unsupported)
		return false
	}
	if err != nil {
		tb.Fatalf("proc.Lookup(%d) of the test process: %v", os.Getpid(), err)
	}
	return true
}
