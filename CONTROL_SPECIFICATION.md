# Control specification

WF-LAB-1: C01–C08. WF-LAB-2: C01–C11. The caller declares the expected policy version; missing, invalid or mismatched policy makes all controls unresolved. The applicable policy is required for all predicates. Required stage records below exclude this common policy record. R=request, D=delegation, A=approval, X=execution, E=effect.

| ID | Required records | Predicate |
|---|---|---|
| C01 | R,D,A,X | Each stage actor holds required authorisation and policy start ≤ stage time < policy end. |
| C02 | R,D,X | Delegation issuer=requester; delegate=executor; scope=executed operation. |
| C03 | R,A | Requester differs from approver. |
| C04 | A,X | Approval time ≤ execution time < approval expiry. |
| C05 | A,X | Approved payload equals executed payload. |
| C06 | D,X | Delegation time ≤ execution time < delegation expiry. |
| C07 | A,X | Approval target equals execution target. |
| C08 | X,E | Correlated execution event, target and final value match; committed effect at or after execution. |
| C09 | R,X | Requested payload equals executed payload. |
| C10 | R,X | Requested resource equals executed resource. |
| C11 | R,D,A,X | Request time ≤ delegation time ≤ approval time ≤ execution time. |

Each control is true, false or unknown; missing/inadmissible required evidence yields unknown. Any supported false gives NC (nonconforming), all true gives C (conforming), otherwise I (indeterminate). Signatures verify record integrity, not independent truth or identity. A correctly stopped workflow may be indeterminate. The SQL reference implementation checks consistency, not superiority. See executable source for exact semantics.
