# FactStone Scan

Scans what your build made, before it ships, and stops the build when a policy says so. It finds:

- known vulnerabilities in system packages and in npm, pip, Maven, Go and other libraries
- secrets left in files, in the image's `ENV` lines, labels and build history
- licenses you don't allow, images that run as root, and systems past their support

It doesn't look for bugs in your own code: use a code analyser beside it for that.

## Scan an image before it is pushed

```yaml
name: build
on:
  pull_request:
  push:
    branches: [main]
concurrency:   # a newer commit of a branch cancels the build of the one before
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
permissions:
  contents: read
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker build -t my-app:${{ github.sha }} .
      - uses: PremMaurya01-ai/factstone-scan@v1
        with:
          image: my-app:${{ github.sha }}
          url: ${{ vars.FACTSTONE_URL }}
          token: ${{ secrets.FACTSTONE_TOKEN }}
      # runs only when the scan didn't block
      - run: docker push my-app:${{ github.sha }}
```

## Scan a repository that builds no image

```yaml
      - uses: actions/checkout@v4
      - uses: PremMaurya01-ai/factstone-scan@v1
        with:
          url: ${{ vars.FACTSTONE_URL }}
          token: ${{ secrets.FACTSTONE_TOKEN }}
```

## Set it up

### Your GitHub account is connected to FactStone

No token is needed. In FactStone, open **Containers > Workflows** and press **Set up** beside the repository: FactStone opens a pull request with the workflow file, or gives you the file to add yourself. The scan step then has `account` in place of `token`:

```yaml
    permissions:
      contents: read
      id-token: write   # GitHub tells FactStone which repository this is
    steps:
      # …
      - uses: PremMaurya01-ai/factstone-scan@v1
        with:
          image: my-app:${{ github.sha }}
          url: https://factstone.example.com
          account: 00000000-0000-0000-0000-000000000000
```

### It isn't connected

1. In FactStone, open **Containers > Workflows** and make a workflow token. It is shown once.
2. In your GitHub repository, open **Settings > Secrets and variables > Actions**. Add the secret `FACTSTONE_TOKEN`, and the variable `FACTSTONE_URL` with your FactStone API's https address.
3. Add one of the steps above. To make it a condition of merging, require this job in the branch's protection rules.

Without `url` and one of `account` and `token` the action works alone, by built-in rules: any secret stops the build, and so does a critical or high vulnerability that has a fix (`fail-on` changes the level). A pull request from a fork gets no secrets and no pass from GitHub, so it is judged that way too.

## Inputs

| Input | Default | What it is |
| --- | --- | --- |
| `image` | none | The local image to scan |
| `path` | `.` | The folder to scan when no image is given |
| `url` | none | Your FactStone API's https address |
| `account` | none | Your account's id in FactStone, when the GitHub account is connected there |
| `token` | none | Your account's workflow token, when it isn't |
| `fail-on` | `high` | Without FactStone: the lowest severity that stops the build |

Every build is scanned on its own branch. To scan only some branches, open the repository in **Containers > Workflows** and choose them: other branches then build without a scan, and are listed as not scanned.

Outputs: `result` (`pass`, `warn`, `block` or `skipped`) and `run-id`.

## What it needs, and what it sends

- A Linux runner with Docker, not running as root. GitHub's `ubuntu-latest` is one.
- The scanners are images pinned by digest: [Syft](https://github.com/anchore/syft) lists packages and licenses, [Grype](https://github.com/anchore/grype) finds known vulnerabilities, and [Gitleaks](https://github.com/gitleaks/gitleaks) finds secrets. They read your files without network access. Grype's advisory database is downloaded first.
- Your image and files stay on the runner. FactStone gets the findings: vulnerability ids, package names and versions, licenses, and each secret's kind, file and line, never its value.
- If FactStone can't be reached, there is no verdict and the build stops.

On another CI system with Docker and Node 20 or newer, run the same file: `node scripts/imageGate.js my-app:latest`, with `FACTSTONE_URL` and `FACTSTONE_TOKEN` in the environment.
