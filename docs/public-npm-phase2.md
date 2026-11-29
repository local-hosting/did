# Phase 2 — public npm (after port gate)

Do **not** enable until JS + Swift vector suites are green and downstream apps consume published `@local-hosting/did` without portal.

1. Claim `@local-hosting/did` on npmjs (org scope).
2. Add `NPM_TOKEN` GitHub secret (`TF_PACKAGES_TOKEN` stays for GH Packages during transition).
3. Extend `.github/workflows/publish.yml` with an npmjs job + provenance.
4. Open the repository; document dual-publish window.
5. Bump consumer apps from GitHub Packages → npmjs in dedicated integration PRs.

Phase 1 (private GH Packages restricted) remains default until step 5 merges.