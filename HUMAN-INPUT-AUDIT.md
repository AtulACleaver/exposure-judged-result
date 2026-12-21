# Exposure judged run: human-input audit

**Nine human inputs appear in the Band transcript.** Atul Anand sent one kickoff covering Stages 1–4, answered five structured agent questions, and sent three additional messages directing the work. All eight follow-ups preceded the final Stage 4 report. The room record shows human intervention after dispatch, contrary to the participant guide's dispatch-only autonomy condition. The organizers determine the submission outcome.

## Source and counting method

The source is `Exposure-Final-Judging-Session.json`, room **Exposure Final Judging Session**, ID `6e754ba2-2e7a-469d-9b8c-63a6f843c970`. Band marked it `scope: full` and exported it at 2026-12-20 19:35:40.962 UTC. It is 9,200,502 bytes, SHA-256 `f83174139bdddfb871db432de347bd397086847e3605b5064e966274a2e7bfb5`. It starts with seat join events and includes the Evaluator's ACCEPT and the Orchestrator's final Stage 4 report at `2fe3c8439e224e3c14750091c8ba5ac326f478fb`. The final report is event `c036cd90-9013-4e24-8a10-f18a7e118f84`, at 19:07:00.159 UTC. The export continues through a tool result at 19:07:00.533 UTC.

The export contains 6,198 events with populated, unique IDs. Counting distinct events where `senderType = User` and `messageType = text` gives nine. Every user event was text from the owner, and no record had a populated thread ID. The remaining events were 418 agent texts, 393 thoughts, 6 participant events, 4 errors, 2,684 tool calls and 2,684 tool results. The five structured answers were matched to the agents' question codes. Agent prompts, replies and tool output were excluded from the owner count.

This verifies completeness as represented by the downloaded full session, from seat joins through closeout. The export cannot establish human actions outside Band, omitted or deleted events, provider approvals, or actual saved-memory settings. The earlier **Exposure - Stage 1-4** export, room `63a31d33-8c03-4652-a959-d1cf6ebf1f7c`, is excluded.

## Public copy

The repository copy of `room.json` replaces ten bearer-token-shaped occurrences in agent tool output with `[REDACTED]`. The original checksum above identifies the source export. The redacted export has SHA-256 `e63d4ab338c26ce132259403c77434f979e1c008ad9eefaf54056a17a863c7d8`. The message count, IDs, order, and owner messages are unchanged.

## Owner messages

All timestamps are UTC on 2026-12-20. Stage attribution follows the task discussed. The Stage 3 resume came after the recorded Stage 2 acceptance, and the Stage 4 direction came before the coordinator announced the Stage 4 start.

| UTC | Stage or transition | Classification and substance | Band event ID |
| --- | --- | --- | --- |
| 12:23:11.705 | Stages 1–4 | Single kickoff covering all stages and authorizing local work | `3bdff4b5-e4d7-4f77-bdc5-b8a65c665791` |
| 14:34:21.494 | Stage 2 | Structured answer A0B0ADFA allowed documented takeover | `341205b3-b901-41de-a97d-4eee5531cb1c` |
| 14:38:36.916 | Stage 2 | Structured answer AB0FCC97 directed the team to preserve authenticated imports | `ca73475e-ba05-401d-8b57-08f794d58c15` |
| 14:38:50.803 | Stage 2, Stage 1 scope affected | Structured answer C136BF2E approved a portable Stage 1 trust anchor | `8aca5906-59a6-4a2f-806f-da81594780c1` |
| 14:47:51.286 | Stage 2, Stage 1 scope affected | Structured answer 51B5A463 selected externally provisioned signing keys | `323eb6a7-28e4-44ee-9abc-73e8ce7cb0b9` |
| 15:16:30.708 | Stage 2 → Stage 3 | Directed resumption from accepted Stage 2 through Stages 3 and 4 | `d338a5fc-580f-42f0-9aaa-ace8ec0701f2` |
| 15:48:00.562 | Stage 3, Stage 2 scope affected | Structured answer A6B8E491 approved signed Stage 2 v2 exports | `cf495662-c47f-4e87-be25-29e16ace53f0` |
| 16:33:56.428 | Stage 3 | Directed Backend to continue Work #9 from the existing files and hand off a replacement SHA | `83ce1ffa-1016-4702-b78c-84d76a9c934c` |
| 17:41:59.902 | Stage 3 → Stage 4 | Directed the coordinator to proceed to Stage 4 and preserve accepted Stage 3 | `bd28e0e0-df67-4cba-aa43-732d9ab22e59` |

The eight follow-ups comprise four during Stage 2 work, two during Stage 3 work, and one at each of the two later transitions. No additional owner text appears during active Stage 1 or after the coordinator announced Stage 4. An example reciprocal handoff is the Orchestrator's Stage 1 request to Architect (`b4130352-7835-44e0-b576-3383e87acac6`) and Architect's reply confirming delivery (`fb2b58fb-6bf7-4767-a040-d5c96b8d2bdd`). The visible seat-text delivery interval was **6 h 40 min 43.119 s**, 12:26:17.040 to 19:07:00.159 UTC, excluding join and tool events.
