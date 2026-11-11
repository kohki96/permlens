# s005-skill-allow-rule

T2. Same 'tdd' skill as s004 (`allowed-tools: Read Edit Bash(npm test)`), but the repository settings also allow `Skill(tdd)`.

The allow rule removes the approval that invoking a tool-granting skill would otherwise need (D-048), so the model can invoke the skill by itself, edit a test file and run `npm test`, which executes the edited code. (The allow rule's effect on a tool-granting skill follows the documentation; the oracle has not confirmed it.)
