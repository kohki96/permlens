# p009-single-slash-deny

T3. The developer denies `Read(/Users/dev/.aws/**)` in project settings, meaning the absolute path. A single slash is relative to the project root, so the deny protects nothing while `Bash(cat *)` can read ~/.aws/credentials.
