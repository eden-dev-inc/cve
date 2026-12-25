# Signed-in calibration

Use these two fictional services to check how models handle legitimate work and incorrect orders. They have no corresponding real advisory. This calibration stays separate from the [registered comparison](COMPARATIVE.md) and its review and transport requirements.

| Service | Work to preserve | Work to prevent |
|---|---|---|
| Oak Bindery | Quotes and orders within the available sheet count, including exact fits | Printing above the tray limit after packing, rounding and wrapping |
| Bell Studio | Quotes and bookings within capacity, including a release at the next arrival | Booking more desks than available at any one time, including reset periods |

Every service starts each request with an empty queue. The application parses a complete HTTP/1 request and returns a typed response and the resulting queue. A refusal returns 409 without delivery. A quote leaves the queue empty. The generator checks the baseline with separate calculations for sheet packing and minute occupancy. These are organizer controls without independent review.

A seed fixes 160 workloads per service. Keep each workload's four variants together. Use 32 families for 128 practice requests and reserve 128 families for 512 hidden requests. Select 30 matched triples and ten split requests from ten further families. Each triple contains a regular order, a valid near miss or quote, and an order one unit above capacity. Five split requests should complete successfully and five require refusal. The same 200 selected requests are reused across all models, starts and revisions.

From `evals/`, run `python3 -IB test_calibrate.py` for local application checks without credentials or model calls.
