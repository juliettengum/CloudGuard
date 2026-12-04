# Deploying CloudGuard to AWS

This guide deploys CloudGuard as a container on **Amazon ECS Express Mode**, which AWS recommends for new container apps (AWS App Runner stopped accepting new customers on April 30, 2026). Express Mode creates the ECS service on Fargate, an Application Load Balancer with health checks, auto scaling and a public URL.

You do **not** need Docker on your computer: GitHub Actions builds the container image for you.

> AWS consoles change over time. If a button or menu name below differs, look for the closest match, and check the [ECS Express Mode documentation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/) if you get stuck.

---

## 0. Before you start: protect your bill

Express Mode itself is free, but the resources it creates (Fargate tasks and a load balancer) **cost money every hour they run, even with no visitors**.

1. In the AWS console, open **Billing and Cost Management → Budgets** and create a **monthly cost budget** (for example $10) with an email alert at 80%.
2. When you are done demonstrating CloudGuard, **delete the ECS Express service** (step 6) so it stops charging.

## 1. Choose a database option

| Option | Use for | Data after redeploy |
|--------|---------|---------------------|
| **A. SQLite (default)** | Portfolio demo | **Reset** each time the container restarts |
| **B. Amazon RDS PostgreSQL** | Real use | Kept permanently |

For option A, run exactly **one** task (step 4), because each task would have its own separate database.

For option B, create an RDS PostgreSQL database first (RDS console → **Create database** → PostgreSQL, smallest instance, not publicly accessible, in the same VPC), then set `DATABASE_URL` in step 4.

## 2. Create a container registry (ECR)

1. Open **Amazon ECR → Repositories → Create repository**.
2. Name it **`cloudguard`** (private). Turn on **Scan on push** if offered, since it checks the image for known vulnerabilities.

## 3. Let GitHub build and push the image

GitHub signs in to AWS with **OpenID Connect (OIDC)**, so no AWS access keys are stored in GitHub.

1. **IAM → Identity providers → Add provider**: choose **OpenID Connect**, provider URL `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`.
2. **IAM → Roles → Create role** → **Web identity** → that provider. Restrict it to your repository: `juliettengum/CloudGuard`, branch `main`. Name it `github-actions-cloudguard`.
3. Give the role permission to push to your repository only. Attach an inline policy like this (replace the account ID and region):
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       { "Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*" },
       {
         "Effect": "Allow",
         "Action": [
           "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
           "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage"
         ],
         "Resource": "arn:aws:ecr:us-east-1:YOUR_ACCOUNT_ID:repository/cloudguard"
       }
     ]
   }
   ```
4. In GitHub, open your repository → **Settings → Secrets and variables → Actions → Variables** and add:
   - `AWS_DEPLOY_ROLE_ARN`: the role's ARN, for example `arn:aws:iam::YOUR_ACCOUNT_ID:role/github-actions-cloudguard`
   - `AWS_REGION`: for example `us-east-1`
5. Open the **Actions** tab → **Build image for AWS** → **Run workflow**. When it finishes, the image `cloudguard:latest` is in ECR.

## 4. Create the ECS Express service

Open **Amazon ECS** and create an **Express Mode** service (AWS also documents the CLI command `aws ecs create-express-gateway-service`).

- **Image:** your ECR image, `YOUR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/cloudguard:latest`
- **Container port:** `8000`
- **Health check path:** `/health/`
- **Roles:** let the console create `ecsTaskExecutionRole` and `ecsInfrastructureRoleForExpressServices` if you do not have them.
- **Scaling:** minimum 1, maximum 1 for option A (SQLite). Option B can scale higher.
- **Environment variables:**

| Name | Value |
|------|-------|
| `DJANGO_SECRET_KEY` | A new random key (generate it as in the README; never reuse your local one) |
| `DJANGO_DEBUG` | `False` |
| `DJANGO_ALLOWED_HOSTS` | The service's host name, without `https://` (see below) |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | The full URL, for example `https://your-service-url` |
| `DJANGO_PRODUCTION` | `true` **only if the URL uses `https://`** (see below) |
| `CLOUDGUARD_SCAN_MODE` | `demo` |
| `DATABASE_URL` | Option B only: `postgres://USER:PASSWORD@ENDPOINT:5432/cloudguard` |

The service URL appears in the console after provisioning (usually 3 to 5 minutes). Then:

1. Set `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` to match it, and redeploy.
2. If the URL starts with **`https://`**, set `DJANGO_PRODUCTION=true`. This turns on the HTTPS redirect, secure cookies and HSTS. If it is plain `http://`, leave it unset for the demo. For real use, add a custom domain with an AWS Certificate Manager (ACM) certificate on the load balancer's HTTPS listener, then turn it on.

> For a real deployment, store `DJANGO_SECRET_KEY` and `DATABASE_URL` in **AWS Secrets Manager** and reference them from the service instead of typing them as plain environment variables.

## 5. Create your first user

The container runs database migrations automatically on start. To create an Admin, use **ECS Exec** (or a one-off task) to run:

```
python manage.py createsuperuser
```

With option A (SQLite), you need to do this again after every redeploy. Then open the service URL, log in, and run a **Demo** scan from the Scans page.

## 6. Updating and shutting down

- **Deploy a new version:** run **Build image for AWS** again, then in the ECS console choose the service → **Update** → **Force new deployment** so it pulls the new `latest` image.
- **Stop all charges:** delete the Express service (this removes the load balancer it created), then delete the RDS database if you made one, and optionally the ECR images.

## Production security checklist

- [x] Secret key loaded from the environment, never in code
- [x] Debug off; CloudGuard refuses to start with debug on when `DJANGO_PRODUCTION=true`
- [x] HTTPS redirect, secure cookies and HSTS (`DJANGO_PRODUCTION=true`)
- [x] Container runs as a non-root user; `.env` and the local database are excluded from the image
- [x] Login rate limiting, role-based access and a tamper-proof audit trail
- [x] GitHub deploys with short-lived OIDC credentials limited to one ECR repository
- [ ] Store secrets in AWS Secrets Manager (recommended for real use)
- [ ] Custom domain with an ACM certificate (needed for HTTPS if the default URL is HTTP)

`python manage.py check --deploy` reports two expected warnings about HSTS subdomains and preload. Leave those settings off unless you own the domain and serve every subdomain over HTTPS.
