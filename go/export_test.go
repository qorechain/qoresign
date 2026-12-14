// SPDX-License-Identifier: Apache-2.0

package qoresign

import "sync"

// ResetPassphraseWarning lets a test see the once-per-process warning again.
func ResetPassphraseWarning() { passphraseWarnOnce = sync.Once{} }
