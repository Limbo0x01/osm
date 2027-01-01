---
name: ci-cd
description: "CI/CD pipeline testing. Use when a target has GitHub Actions or GitLab CI workflows, Jenkins, build logs and artifacts, or cloud roles that a pipeline takes."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# CI/CD

Look, don't run: reading public workflows, logs and artifacts changes nothing. A pull request or a job in the target's own
repository does, and everybody sees it: try an attack only in a copy of yours with secrets you made up, unless the
program says otherwise.

GitHub Actions: read .github/workflows/*.yml
1. Who can start it with secrets? pull_request_target, workflow_run, issue_comment, issues, discussion: strangers can.
   pull_request from a fork has no secrets and a read-only token.
   Since 2 December 2026 public repositories block pull_request_target unless a policy allows it: are there runs after that
   date? It takes its workflow from the default branch, so a file in an old branch doesn't count.
2. Does a stranger's text get into a script? ${{ github.event.issue.title }}, .body, .pull_request.head.ref (the branch's
   name), .comment.body, head_commit.message, github.head_ref inside run: or actions/github-script: that is a hole. Put in
   env: first and used as "$TITLE", it is not.
3. Does it check out the stranger's code (ref: head.sha or head.ref) under 1, and then run anything from it: npm install,
   make, tests, a local action? That is enough, without 2.
   actions/checkout refuses a fork's code under pull_request_target and workflow_run (v7, and @v4 or @v5 by tag since July
   2026). Still open: an older one pinned by commit or full version, allow-unsafe-pr-checkout: true, git fetch or gh pr
   checkout in run:, and issue_comment.
4. A guard that helps? An if: on author_association, a label (can code change after the label?), an environment with
   approval, permissions: read.
5. runs-on: self-hosted in a public repository. uses: of an action by tag or branch, not by commit; its owner's name free?
6. Cache written by a pull request and read by a release; an artifact from a pull request that workflow_run unpacks.
7. id-token: write with a cloud role: does the role's trust name this repository and branch, or repo:ORG/*?
Tool: zizmor .github/workflows/ (its hits are leads).

GitLab: .gitlab-ci.yml, jobs for forks' merge requests, unprotected variables, runner tokens, public job logs.

Jenkins: the X-Jenkins header has the version.
- /script and /scriptText without a login: println(48211*7). A login page there is no finding.
- /asynchPeople/, /job/NAME/ws/, /job/NAME/lastBuild/console, /env-vars.html open to all?
- CVE-2024-23897 (up to 2.441 and LTS 2.426.2): the CLI reads files: who-am-i "@/etc/hostname".

What lies around
- Logs, artifacts, images (docker history --no-trunc) and packages: keys, .env, .npmrc, *.tfstate. api-key-leaks says how to
  check a key without using it. Package names of their own that are free: dependency-confusion.

Proof
- The line where a stranger's text or code gets in, the trigger, and what the job holds then (secrets, token rights); with
  a run in your own copy that shows a made-up secret. Jenkins: the calculated number.

Do not report
- pull_request_target that only labels or comments, without the stranger's code or text in a script.
- An action not pinned to a commit, alone. A tfstate without secrets in it. Keys from an example.
