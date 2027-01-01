package data

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gemaraproj/go-gemara"

	rootdata "github.com/revanite-io/pvtr-aws-s3/data"
	"github.com/revanite-io/pvtr-aws-s3/evaluation_plans/reusable_steps"
)

// Steps for the CCC Core controls that the ObjStor catalog imports.

// manualReview reports NeedsReview for a requirement the collected data cannot
// show. The message says what to confirm.
func manualReview(payloadData any, message string) (gemara.Result, string, gemara.ConfidenceLevel) {
	if _, malformed := reusable_steps.VerifyPayload(payloadData); malformed != "" {
		return gemara.Unknown, malformed, gemara.Undetermined
	}
	return gemara.NeedsReview, message, gemara.Undetermined
}

func isOn(setting *bool) bool { return setting != nil && *setting }

func isEnabled(state *string) bool { return state != nil && *state == "Enabled" }

// accessLogState describes the bucket's server access logs. They name the
// requester, but S3 does not promise to deliver every record.
func accessLogState(payload rootdata.Payload) string {
	switch {
	case payload.Logging == nil:
		return "The plugin could not read the server access logging settings"
	case !payload.Logging.Enabled || payload.Logging.TargetBucket == nil:
		return "Server access logs are off for this bucket"
	}
	return "Server access logs go to " + *payload.Logging.TargetBucket + ", but S3 delivers them on a best-effort basis"
}

// --- Core CN01: Encryption in Transit ---

// BucketPolicyEnforcesSSL verifies that the bucket policy denies unencrypted
// transport. The S3 endpoints accept plain HTTP otherwise.
func BucketPolicyEnforcesSSL(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.BucketPolicy == nil {
		return gemara.NeedsReview, "The plugin could not read the bucket policy. Confirm that it denies every request with aws:SecureTransport set to false", confidence
	}
	if !payload.BucketPolicy.HasSSLOnlyPolicy {
		return gemara.Failed, "The bucket policy does not deny every request sent over plain HTTP. It needs a statement that denies s3:* to everyone, for the bucket and its objects, when aws:SecureTransport is false", gemara.High
	}
	return gemara.Passed, "The bucket policy denies every request sent over plain HTTP", gemara.High
}

// OnlyTls13Allowed verifies that the bucket policy denies TLS 1.2 and earlier.
func OnlyTls13Allowed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.BucketPolicy == nil {
		return gemara.NeedsReview, "The plugin could not read the bucket policy. Confirm that it denies every request with s3:TlsVersion below 1.3", confidence
	}
	if !payload.BucketPolicy.RequiresTLS13 {
		return gemara.Failed, "S3 accepts TLS 1.2, and the bucket policy does not deny every request with s3:TlsVersion below 1.3", gemara.High
	}
	return gemara.Passed, "The bucket policy denies every request sent with TLS 1.2 or earlier", gemara.High
}

// SshNotOffered reports that the SSH requirement does not apply.
func SshNotOffered(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.NotApplicable, "S3 has no SSH or SFTP endpoint, so no port is exposed for SSH. AWS Transfer Family offers SFTP as a service of its own", gemara.High
}

// IanaPortAssignmentsReview covers the ports of the S3 endpoints.
func IanaPortAssignmentsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "AWS runs the S3 endpoints, and a bucket has no port settings. Confirm that any load balancer or proxy in front of the bucket uses the ports assigned to its protocols")
}

// MutualTlsReview covers client certificates.
func MutualTlsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "A bucket has no setting that requires client certificates. Confirm whether a proxy in front of the bucket requires them")
}

// --- Core CN02 and CN11: Encryption at Rest and Keys ---

// EncryptedAtRest reports that new objects are encrypted, which cannot be
// turned off. Objects from before S3 did this by default may not be.
func EncryptedAtRest(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "S3 encrypts every new object with AES-256. The plugin does not check the objects themselves, and those uploaded before January 5, 2023 can be unencrypted", gemara.Medium
}

// KeyAlgorithmCurrent reports the algorithm of the keys.
func KeyAlgorithmCurrent(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "S3 encrypts objects with AES-256, whether S3, KMS or the client holds the key. It accepts only symmetric KMS keys", gemara.Medium
}

// usesKMS reports whether the bucket encrypts new objects with a KMS key.
func usesKMS(payload rootdata.Payload) bool {
	return payload.Encryption != nil && payload.Encryption.SSEAlgorithm != nil &&
		strings.HasPrefix(*payload.Encryption.SSEAlgorithm, "aws:kms")
}

// CustomerManagedKeyUsed verifies that the bucket's default key is a customer
// managed KMS key. Only an alias shows who manages a key: aliases that start
// with aws/ belong to keys that AWS manages.
func CustomerManagedKeyUsed(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Encryption == nil || payload.Encryption.SSEAlgorithm == nil {
		return gemara.NeedsReview, "The plugin could not read the default encryption settings. Confirm that the default key is a customer managed KMS key", confidence
	}
	if !usesKMS(payload) {
		return gemara.Failed, "New objects are encrypted with keys that S3 manages, unless a request names another key", gemara.High
	}

	key := ""
	if payload.Encryption.KMSMasterKeyID != nil {
		key = *payload.Encryption.KMSMasterKeyID
	}
	_, alias, isAlias := strings.Cut(key, "alias/")
	switch {
	case key == "" || strings.HasPrefix(alias, "aws/"):
		return gemara.Failed, "New objects are encrypted with the KMS key that AWS manages for S3, unless a request names another key", gemara.High
	case isAlias:
		return gemara.Passed, "New objects are encrypted with the customer managed key " + key + " by default. The plugin checked only the default key, not the keys of existing objects or whether a request can use another key", gemara.Medium
	}
	return gemara.NeedsReview, "New objects are encrypted with the KMS key " + key + " by default. The plugin does not read KMS. Confirm that the key is customer managed and not the one AWS manages for S3", confidence
}

// KeyRotationReview covers the age of the active key.
func KeyRotationReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	if payload.Encryption != nil && !usesKMS(payload) {
		return manualReview(payloadData, "The bucket uses keys that S3 manages. AWS rotates them, and the bucket does not show when. Confirm that the organization accepts this, or set a customer managed KMS key with a rotation period")
	}
	return manualReview(payloadData, "The plugin does not read KMS. Confirm that the bucket's KMS key is rotated within the required period")
}

// KeyAccessReview covers who can use the key.
func KeyAccessReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	if payload.Encryption != nil && !usesKMS(payload) {
		return manualReview(payloadData, "The bucket uses keys that S3 manages, so the organization does not control who can use them. Confirm that the organization accepts this")
	}
	return manualReview(payloadData, "The plugin does not read KMS. Confirm that the key policy, IAM policies and grants let only approved identities use the bucket's KMS key")
}

// --- Core CN03 and CN05: Authentication and Authorization ---

// MfaForConsoleReview covers MFA for people who use the AWS console.
func MfaForConsoleReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "MFA for the AWS console is set in IAM, IAM Identity Center or an external identity provider, which the plugin does not read. Confirm that it is required for everyone with access to this account")
}

// AnonymousReadRefused verifies that public requests cannot read the bucket or
// its objects.
func AnonymousReadRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicAccessRefused(payloadData, publicAccessCheck{
		permissions: []string{"READ", "READ_ACP", "WRITE", "WRITE_ACP", "FULL_CONTROL"},
		// What a public policy allows does not matter much here. Most allow reads.
		anyPublicPolicyFails: true,
		objectACLs:           true,
	})
}

// AnonymousModificationRefused is AnonymousReadRefused for changes.
func AnonymousModificationRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicAccessRefused(payloadData, publicAccessCheck{
		permissions: []string{"WRITE", "WRITE_ACP", "FULL_CONTROL"},
		objectACLs:  true,
	})
}

// AnonymousListingRefused is AnonymousReadRefused for listing objects, which an
// object's own ACL cannot allow.
func AnonymousListingRefused(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return publicAccessRefused(payloadData, publicAccessCheck{
		permissions: []string{"READ", "FULL_CONTROL"},
	})
}

type publicAccessCheck struct {
	permissions          []string // ACL permissions that count
	anyPublicPolicyFails bool     // or else a public policy needs a review
	objectACLs           bool     // whether the ACLs of single objects count
}

// publicAccessRefused passes when neither the bucket policy nor an ACL can give
// access without credentials. That is either because there is no such grant or
// because the bucket's public access block makes S3 ignore it. The block does
// not limit a policy that S3 does not consider public, even if that policy
// allows anyone in some network.
func publicAccessRefused(payloadData any, check publicAccessCheck) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	block := payload.PublicAccessBlock
	policyBlocked := block != nil && isOn(block.RestrictPublicBuckets)
	aclsIgnored := block != nil && isOn(block.IgnorePublicAcls) || payload.ACL != nil && payload.ACL.Disabled

	var public, unclear []string
	policy := payload.BucketPolicy
	switch {
	case policy == nil:
		unclear = append(unclear, "The plugin could not read the bucket policy")
	case !isOn(policy.IsPublic) && policy.AllowsEveryone:
		unclear = append(unclear, "The bucket policy allows requests by anyone that meet its conditions, such as coming from an IP range. They may need no credentials, and the public access block does not stop them if S3 does not consider the policy public")
	case policyBlocked:
	case policy.IsPublic == nil:
		unclear = append(unclear, "The plugin could not read whether the bucket policy is public")
	case *policy.IsPublic && check.anyPublicPolicyFails:
		public = append(public, "the bucket policy is public")
	case *policy.IsPublic:
		unclear = append(unclear, "The bucket policy is public, and the plugin does not check which requests it allows")
	}
	if !aclsIgnored {
		if payload.ACL == nil {
			unclear = append(unclear, "The plugin could not read the bucket's ACL")
		} else {
			for _, grant := range payload.ACL.PublicGrants {
				if slices.Contains(check.permissions, grant.Permission) {
					public = append(public, fmt.Sprintf("the bucket's ACL gives %s to %s", grant.Permission, grant.Grantee))
				}
			}
		}
		if check.objectACLs {
			unclear = append(unclear, "Objects can have public ACLs of their own, which the plugin does not read")
		}
	}

	switch {
	case len(public) > 0:
		return gemara.Failed, "The bucket allows public access: " + strings.Join(public, ", ") + ". The bucket's public access block does not stop this. The plugin does not read the account's block, which could", gemara.Medium
	case len(unclear) > 0:
		return gemara.NeedsReview, strings.Join(unclear, ". ") + ". Confirm that requests without credentials are refused, and that all settings of the public access block are on", confidence
	case policyBlocked && aclsIgnored:
		return gemara.Passed, "S3 ignores public ACLs on this bucket, and its public access block restricts public policies to the bucket owner's account", gemara.High
	}
	return gemara.Passed, "Neither the bucket policy nor an ACL gives public access", gemara.High
}

// CrossTenantAccessReview covers identities from other AWS accounts.
func CrossTenantAccessReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not check which accounts the bucket policy, ACLs and access points let in. Confirm that identities from other organizations have access only if they are approved, for example with an aws:PrincipalOrgID condition")
}

// ExistenceHiddenReview covers what a refused request reveals.
func ExistenceHiddenReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The S3 endpoint answers requests from the internet, and its answer differs for buckets that exist and buckets that do not. Confirm that the organization accepts this")
}

// RequestOriginReview covers limits on where requests may come from.
func RequestOriginReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not check network limits. Confirm that the bucket policy or a resource control policy denies requests from outside the trust perimeter, for example with aws:SourceVpce or aws:SourceIp conditions")
}

// --- Core CN04, CN07, CN09 and CN16: Logging and Alerts ---

// AdminActivityLogged verifies that configuration changes are logged. Event
// history has those to the bucket. Changes to an object's ACL, tags, retention
// and legal hold are data events, which need a trail.
func AdminActivityLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	message = "CloudTrail event history records each change to the bucket's configuration with its caller, time and result. It is always on and keeps the last 90 days. "
	if payload.CloudTrail != nil && payload.CloudTrail.WritesTrail != "" {
		return gemara.Passed, message + "The CloudTrail trail " + payload.CloudTrail.WritesTrail + " records changes to the settings of objects", gemara.High
	}
	return gemara.NeedsReview, message + "It leaves out changes to the settings of objects, such as ACLs, tags and retention, and the plugin found no running trail that logs data events for all object changes. Confirm that these changes are logged", confidence
}

// DataChangesLogged verifies that CloudTrail logs every change to an object.
func DataChangesLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataEventsLogged(payloadData, "object changes", func(trails *rootdata.CloudTrailData) string { return trails.WritesTrail })
}

// DataReadsLogged verifies that CloudTrail logs every read of an object.
func DataReadsLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataEventsLogged(payloadData, "object reads", func(trails *rootdata.CloudTrailData) string { return trails.ReadsTrail })
}

// EnumerationLogged verifies that CloudTrail logs listing and probing, which
// are reads.
func EnumerationLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return dataEventsLogged(payloadData, "object reads and listings", func(trails *rootdata.CloudTrailData) string { return trails.ReadsTrail })
}

func dataEventsLogged(payloadData any, events string, trailFor func(*rootdata.CloudTrailData) string) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.CloudTrail != nil {
		if trail := trailFor(payload.CloudTrail); trail != "" {
			return gemara.Passed, "The CloudTrail trail " + trail + " logs data events for all " + events + " in this bucket, with the caller, time and result", gemara.High
		}
	}
	if payload.CloudTrail == nil || payload.CloudTrail.Incomplete {
		return gemara.NeedsReview, "The plugin could not read all CloudTrail trails. Confirm that a running trail logs data events for all " + events + " in this bucket", confidence
	}
	message = "No running CloudTrail trail logs data events for all " + events + " in this bucket. " + accessLogState(payload)
	if payload.Logging == nil || payload.Logging.Enabled {
		return gemara.NeedsReview, message + ". Confirm that server access logs are on and enough for the organization", confidence
	}
	return gemara.Failed, message, gemara.High
}

// EnumerationAlertsReview covers detection of enumeration.
func EnumerationAlertsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read GuardDuty or CloudWatch. Confirm that one of them sends an alert when someone enumerates the bucket, for example with GuardDuty S3 Protection")
}

// LogsKeptElsewhere verifies that the bucket does not store the logs about
// itself.
func LogsKeptElsewhere(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	accessLogs := payload.Logging != nil && payload.Logging.Enabled && payload.Logging.TargetBucket != nil
	if accessLogs && *payload.Logging.TargetBucket == payload.BucketName {
		return gemara.Failed, "The bucket stores its own server access logs, so whoever can read or delete its objects can do the same to the logs", gemara.High
	}
	if payload.CloudTrail != nil && slices.Contains(payload.CloudTrail.LogBuckets, payload.BucketName) {
		return gemara.Failed, "A CloudTrail trail delivers its logs to this bucket, so whoever can read or delete its objects can do the same to the logs about it", gemara.High
	}
	if payload.Logging == nil || payload.CloudTrail == nil || payload.CloudTrail.Incomplete {
		return gemara.NeedsReview, "The plugin could not read the server access logging settings and all CloudTrail trails. Confirm that none of them deliver to this bucket", confidence
	}
	return gemara.Passed, "Neither server access logs nor a running CloudTrail trail deliver to this bucket. The plugin did not look for other exports of these logs", gemara.Medium
}

// LogSettingChangeReview covers turning logs off or sending them elsewhere.
func LogSettingChangeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "CloudTrail event history cannot be turned off, but trails and server access logs can be changed while the bucket stays in use. Confirm that only approved identities can change them, for example with a service control policy")
}

// ChangeAlertsReview covers alerts on changes to protective settings.
func ChangeAlertsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "CloudTrail records these changes, but the plugin does not read EventBridge rules, CloudWatch alarms or AWS Config. Confirm that one of them sends these changes to a monitored channel")
}

// --- Core CN06 and CN10: Locations ---

// LocationReview reports the bucket's region, for comparison with the
// organization's approved list. Objects are stored in the same region.
func LocationReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	return manualReview(payloadData, "The bucket and its objects are in "+payload.Region+". Confirm that the organization approves this region")
}

// ReplicationDestinationsReview lists where replication rules copy objects to.
func ReplicationDestinationsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	if payload.Replication == nil {
		return manualReview(payloadData, "The plugin could not read the replication rules. Confirm that they copy objects only to approved buckets")
	}
	if len(payload.Replication.Rules) == 0 {
		return manualReview(payloadData, "No replication rule is enabled. The plugin does not read AWS DataSync or AWS Backup. Confirm that they copy objects only to approved locations")
	}
	var destinations []string
	for _, rule := range payload.Replication.Rules {
		if !slices.Contains(destinations, rule.DestinationBucket) {
			destinations = append(destinations, rule.DestinationBucket)
		}
	}
	return manualReview(payloadData, "Replication rules copy objects to "+strings.Join(destinations, ", ")+". Confirm that these buckets are approved")
}

// --- Core CN08 and CN14: Replication and Backups ---

// oneZoneClass is the only storage class of general purpose buckets that keeps
// objects in a single Availability Zone.
const oneZoneClass = "ONEZONE_IA"

// DataStoredInSeveralZones verifies that no lifecycle rule moves objects to a
// storage class that uses one Availability Zone.
func DataStoredInSeveralZones(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Lifecycle == nil {
		return gemara.NeedsReview, "The plugin could not read the lifecycle rules. Confirm that none move objects to One Zone-IA, which keeps them in one Availability Zone", confidence
	}
	if slices.Contains(payload.Lifecycle.TransitionClasses, oneZoneClass) {
		return gemara.Failed, "A lifecycle rule moves objects to One Zone-IA, which keeps them in one Availability Zone", gemara.High
	}
	return gemara.Passed, "S3 stores objects in at least three Availability Zones, and no lifecycle rule moves them to One Zone-IA. The plugin does not check whether single objects were uploaded to that class", gemara.Medium
}

// ReplicationStatusReview covers reports on the state of the copies.
func ReplicationStatusReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Replication == nil {
		return gemara.NeedsReview, "The plugin could not read the replication rules. Confirm that replication metrics are on for each of them", confidence
	}
	if len(payload.Replication.Rules) == 0 {
		return gemara.NeedsReview, "No replication rule is enabled, and S3 does not report on the copies it keeps within the region. Confirm that the status of any other copies is tracked", confidence
	}
	for _, rule := range payload.Replication.Rules {
		if !rule.MetricsEnabled {
			return gemara.NeedsReview, "Replication metrics are off for the rule that copies to " + rule.DestinationBucket + ". Confirm that its replication status is tracked some other way", confidence
		}
	}
	return gemara.Passed, "Every enabled replication rule names its destination and has replication metrics, which show the pending bytes, pending operations and latency", gemara.High
}

// objectLockState describes the default retention of the bucket's objects.
func objectLockState(payload rootdata.Payload) string {
	lock := payload.ObjectLock
	switch {
	case lock == nil || !isOn(lock.Enabled):
		return "no Object Lock that the plugin can see"
	case lock.DefaultRetention == nil || lock.DefaultRetention.Mode == nil:
		return "Object Lock but no default retention"
	}
	return "a default retention of " + retentionPeriod(lock.DefaultRetention) + " in " + *lock.DefaultRetention.Mode + " mode"
}

func retentionPeriod(retention *rootdata.RetentionData) string {
	switch {
	case retention.Days != nil:
		return fmt.Sprintf("%d day(s)", *retention.Days)
	case retention.Years != nil:
		return fmt.Sprintf("%d year(s)", *retention.Years)
	}
	return "an unknown period"
}

// BackupImmutabilityReview covers protection of backups for 30 days.
func BackupImmutabilityReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	return manualReview(payloadData, "The plugin does not know where backups of this bucket are kept. Confirm that they cannot be changed or deleted for 30 days. If this bucket itself holds backups, it has "+objectLockState(payload))
}

// RecentBackupReview covers the age of the latest backup.
func RecentBackupReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Versioning keeps old data in the same bucket and is not a backup, and the plugin does not read AWS Backup. Confirm that the latest backup is recent enough")
}
