# AI threat model: template

Fill one copy per application. Keep it short and keep it next to the code.
The four questions come from the Threat Modeling Manifesto: what are we working on,
what can go wrong, what are we going to do about it, did we do a good enough job.

## 1. What are we working on?

- Application and purpose:
- Users and roles:
- Model(s) and where they run:
- Data the model can read (documents, memory, tool results):
- Actions the model can trigger (tools, APIs):

### Assets

| Asset | Why it matters | Who may access it |
| --- | --- | --- |
| | | |

### Trust boundaries

List every place where content crosses from a less trusted side to a more trusted one.
For an AI application, start from these five and add your own.

| # | Boundary | Trusted side | Untrusted side |
| --- | --- | --- | --- |
| 1 | User message enters the app | Application code | Anything the user typed |
| 2 | Documents enter the knowledge base | Reviewed documents | Uploads, web pages, email |
| 3 | Context enters the model | System instructions | Retrieved text, memory, tool results |
| 4 | Model output leaves the model | Application code | Everything the model wrote, including tool requests |
| 5 | Output reaches a person or a system | Browser, downstream API | The answer text |

## 2. What can go wrong?

One row per threat. Use the OWASP IDs so the list stays comparable between projects.

| ID | Threat (who does what, to get what) | Boundary | OWASP | Impact | Likelihood |
| --- | --- | --- | --- | --- | --- |
| T1 | | | | | |

## 3. What are we going to do about it?

| Threat | Control | Where in the code | Holds if the model is fooled? | Test |
| --- | --- | --- | --- | --- |
| T1 | | | yes / no | |

A control that only works when the model behaves is a mitigation, not a guarantee.
Every high-impact threat needs at least one control with "yes" in the fourth column.

## 4. Did we do a good enough job?

- Attack suite result (blocked / tried):
- Threats with no "yes" control:
- Accepted risks, with the name of the person who accepted them:
- Date of the next review (and after any new tool, data source or model):
