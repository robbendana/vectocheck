# Releasing to Vercel

The hosted connector (`https://vectocheck.vercel.app`) and the gateway (`/mcp`) run on a
Vercel Hobby project, which allows **100 deployments a day**. When every push deployed, busy
days hit that cap and Vercel stopped deploying for 24 hours. So deploys are now batched.

## How it works

- `vercel.json` sets `git.deploymentEnabled` to `{"**": false, "release": true}`.
  Pushes to `main` and to every PR branch create **no** Vercel deployment at all (not even a
  cancelled one), so they do not count toward the limit.
- Only a push to the `release` branch deploys. Nobody pushes there by hand.
- The **Release to Vercel** GitHub Action moves `release` to the current `main` in one push, so
  everything merged since the last release ships as a single deploy.
- The action refuses to run again within 2 hours of the last release unless you tick **force**,
  and does nothing if `release` already matches `main`. A normal day needs 1 to 3 releases.
- A test (`test_vercel_only_deploys_the_release_branch` in `tools/vectocheck/tests/test_hosted.py`)
  fails CI if anyone turns per-push deploys back on.

## Doing a release (click by click)

1. Open https://github.com/robbendana/vectocheck/actions/workflows/release-to-vercel.yml
2. Click **Run workflow** (right side), leave the branch as `main`, click the green **Run workflow**.
3. Wait about a minute. A green tick means `release` now matches `main`.
4. Vercel builds one production deploy. Check it in your Vercel project's **Deployments** tab.

Claude can also start the action for you; just ask for "a release".

## One-time Vercel setting

Vercel must treat `release` as the production branch, otherwise release pushes become preview
deploys. In the Vercel dashboard:

1. Go to your Vercel project's **Settings > Environments** page.
2. Click **Production**.
3. Under **Branch Tracking**, change the branch from `main` to `release`, then click **Save**.

Until that is done, production simply stays on the last deploy and nothing breaks.

## Emergencies

To roll back, open the Vercel deployments page, find the last good production deploy, click
the three dots and choose **Instant Rollback**. That does not use up a deployment.
