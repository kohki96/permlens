# p008-deny-write-path

T3. The team writes deny `Write(secrets/**)` and `Write(.env)`, believing Write(path) is a valid rule. Per D-016 these match nothing; Edit/Write to those files is still allowed in acceptEdits.
