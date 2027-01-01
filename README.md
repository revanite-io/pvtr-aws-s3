# Privateer Plugin for pvtr-aws-s3

> [!WARNING]
> This service is in early access. Functionality and availability may change without notice.

This plugin provides support for AWS S3 in Privateer, allowing you to manage and interact with your S3 buckets and objects directly from the Privateer interface.

## Configuration

Copy `example-config.yml` to `config.yml` and set `bucketname`:

```yaml
services:
  myService1:
    plugin: privateer/pvtr-aws-s3
    policy:
      catalogs: ["CCC.ObjStor.Controls"]
    vars:
      bucketname: my-s3-bucket-name
```

The plugin finds credentials the same way the AWS CLI does. Set the AWS region to the bucket's region.

> [!NOTE]
> Releases up to v0.6.0 name the catalog `CCC.ObjStor`. Later versions name it `CCC.ObjStor.Controls`. If a run stops with `no requested catalogs matched available suites`, use the name listed as available.

### Required AWS Permissions

The plugin only reads settings. It does not read objects.

| Permission | Used for |
|------------|----------|
| `s3:GetBucketLocation` | Region (required) |
| `s3:GetBucketVersioning`, `s3:ListBucketVersions` | Versioning and MFA delete |
| `s3:GetEncryptionConfiguration` | Default encryption |
| `s3:GetBucketObjectLockConfiguration` | Object Lock |
| `s3:GetBucketPolicy`, `s3:GetBucketPolicyStatus` | TLS and public access |
| `s3:GetBucketPublicAccessBlock`, `s3:GetBucketAcl`, `s3:GetBucketOwnershipControls` | Public access |
| `s3:GetBucketLogging`, `s3:GetBucketTagging` | Server access logs |
| `s3:GetLifecycleConfiguration` | Storage classes and noncurrent versions |
| `s3:GetBucketCORS` | CORS origins |
| `s3:GetReplicationConfiguration` | Replication |
| `cloudtrail:DescribeTrails`, `cloudtrail:GetEventSelectors`, `cloudtrail:GetTrailStatus` | Logging of object reads, changes and deletions |

Without one of the optional permissions, the checks that need it report Needs Review or Unknown.

## Controls Evaluated

The plugin evaluates the CCC Object Storage catalog, v2026.11, and the CCC Core controls it imports. Both catalogs are embedded in the plugin. Requirements the collected data does not show report Needs Review, with what to confirm.

### CCC.ObjStor.Controls (Object Storage)

| Control | Description |
|---------|-------------|
| CN01 | Prevent requests with untrusted KMS keys |
| CN02 | Uniform bucket-level access |
| CN03 | Bucket deletion recovery and retention policy immutability |
| CN04 | Default retention policies |
| CN05 | Object versioning |
| CN07 | MFA delete |
| CN08 | Constraints on presigned URLs |
| CN09 | Public access block |
| CN10 | Storage class transitions |
| CN11 | Noncurrent version expiry |
| CN12 | CORS origins |
| CN13 | Retention lock period |
| CN14 | Access to organization-owned buckets only |
| CN15 | Listing needs authorization |

### CCC.Core.Controls (imported)

| Control | Description |
|---------|-------------|
| CN01 | TLS 1.3 only, and no unencrypted HTTP |
| CN02 | Encryption at rest |
| CN03 | Authentication for the console and the API |
| CN04 | Logging of changes and reads |
| CN05 | Unauthorized and anonymous requests refused |
| CN06 | Bucket in an approved region |
| CN07 | Enumeration logged and alerted on |
| CN08 | Data stored in more than one Availability Zone |
| CN09 | Logs kept apart from the bucket |
| CN10 | Replication to approved destinations |
| CN11 | Encryption key protection |
| CN14 | Recent and immutable backups |
| CN16 | Alerts on changes to protective settings |
