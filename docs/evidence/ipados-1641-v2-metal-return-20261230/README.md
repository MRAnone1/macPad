# Directly read Metal return-control exports

30 December 2026. `manual.json` and `immediate.json` preserve the two existing
exports read from the selected v2 app's temporary report file after the user
explicitly performed each finite run. Each original was saved before asking
for the next run, so later exports cannot overwrite the retained witness.

Only nonempty run IDs are replaced with consistent, distinct UUID placeholders;
JSON formatting is normalized. Event order, values and failed outcomes are
unchanged. Original hashes and retrieval receipts are in the
[dated evidence](../ipados-1641-v2-metal-return-20261230.json).

Both records have correct, distinct frame-specific GPU samples but zero second
presentation time and no second in-app confirmation. The user's separate chat
reports of the visible row swap and normal touch remain outside these files.
They are not inserted as invented events or positive timestamps. The completed
record checker continues to refuse both exports.
