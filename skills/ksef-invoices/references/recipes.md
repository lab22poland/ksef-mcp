# Recipes

Examples use MCP calls; the CLI equivalent is given where it differs.

## Copy one month for the accountant or a monthly report

1. Ask which month and which folder. Suggest a new, empty folder (for example
   `~/Downloads/ksef-2026-11`).
2. `status` – if the last sync was before the end of that month plus a few days, a sync is worth
   it; tell the user it costs about four exports.
3. `sync` with `month: "2026-11"`, `out_dir: "/Users/<user>/Downloads/ksef-2026-11"`
   (CLI: `ksef sync --month 2026-11 --out ~/Downloads/ksef-2026-11`).
4. Report the count (new / replaced / unchanged) and the caveats: issue date vs storage date; a
   month not over yet; invoices sent to KSeF late appear after a later sync – running the same
   command again adds them without touching existing files.

## Purchases from one seller in a period

`search_invoices` with `role: "buyer"`, `seller_nip: "1234567890"`, `issued_from`,
`issued_to`. If you only know the name, use `name` and confirm the NIP from the results.

## Find the invoice behind a bank payment

`search_invoices` with `gross_min` and `gross_max` both set to the paid amount, `role: "buyer"`
and a date range of about one month before the payment. Payments can cover several invoices or
differ from the invoice amount (fees, currency, partial payment): if nothing matches exactly,
widen the range and say so rather than guessing.

## Monthly totals per role (exact decimals)

```sh
ksef --profile NAME --json invoices list --from 2026-11-01 --to 2026-11-30 \
  | python3 -I -c '
import json, sys
from collections import defaultdict
from decimal import Decimal
tot = defaultdict(Decimal)
for inv in json.load(sys.stdin):
    for role in inv["roles"]:
        tot[(role, inv["currency"])] += Decimal(str(inv["gross_amount"]))
for (role, cur), amount in sorted(tot.items()):
    print(f"{role:10} {cur} {amount}")
'
```

State that corrections (`Kor`) are included with their own (possibly negative) amounts.

## Check corrections in a month

`search_invoices` with `invoice_type: "Kor"` and the month's dates, then `get_invoice` with
`include_lines: true` for each. Report the corrected invoice from the correction references and
which lines changed (`before_correction: true` is the old state).

## Is an invoice missing?

Before saying an invoice does not exist:
1. Check `status`: when was the last sync?
2. Search by amount and seller over a wider date range (the issue date may differ from what the
   user expects).
3. Consider that foreign sellers and invoices to private persons are not in KSeF.
4. Only then suggest a sync (with the user's agreement) or a look in Aplikacja Podatnika.
