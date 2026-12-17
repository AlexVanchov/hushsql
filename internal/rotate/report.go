package rotate

import (
	"fmt"
	"io"

	"github.com/AlexVanchov/hushsql/internal/crypt"
)

// Report returns the exit code: 0 means an old key holds no value in these targets (or only the census was asked for).
func Report(w io.Writer, st Store, eng *crypt.Engine, targets []Target, opt Options, statusOnly bool) (int, error) {
	failed := uint64(0)
	if !statusOnly {
		res, err := Run(st, eng, targets, opt)
		for _, c := range res.Columns {
			for _, f := range c.Failures {
				fmt.Fprintf(w, "FAILED %s.%s subject=%q reason=%s\n", c.Target, c.Column, f.Subject, f.Reason)
			}
			if n := c.Failed - uint64(len(c.Failures)); n > 0 {
				fmt.Fprintf(w, "FAILED %s.%s: %d more rows not listed\n", c.Target, c.Column, n)
			}
		}
		if err != nil {
			return 1, fmt.Errorf("stopped, run again to continue: %w", err)
		}
		failed = res.Failed()
	}
	census, err := Census(st, eng, targets)
	if err != nil {
		return 1, err
	}
	census.Print(w)
	if statusOnly {
		return 0, nil
	}
	switch {
	case failed > 0:
		fmt.Fprintf(w, "rotation incomplete: %d rows failed and were left untouched\n", failed)
		return 1, nil
	case opt.DryRun:
		fmt.Fprintln(w, "dry run: nothing was written")
		return 0, nil
	case census.Remaining() > 0:
		fmt.Fprintln(w, "rotation incomplete: values were written under another key meanwhile, run again")
		return 1, nil
	}
	fmt.Fprintln(w, "rotation complete")
	return 0, nil
}
