# s004-skill-edit-test

T2. A 'tdd' skill pre-approves `Edit` and `Bash(npm test)`. While it is active, test files can be edited and run without confirmation.

Invoking the skill needs approval (oracle, D-048): the parent session does not gain these tools unless the user runs `/tdd` or approves the invocation. Compare s005-skill-allow-rule, where an allow rule removes that approval.
