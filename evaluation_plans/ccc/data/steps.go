package data

import (
	"fmt"
	"strings"

	"github.com/gemaraproj/go-gemara"

	"github.com/revanite-io/pvtr-aws-s3/evaluation_plans/reusable_steps"
)

// --- CN01: KMS Key Trust ---

// KMSEncryptionConfigured verifies that server-side encryption uses a customer-managed KMS key.
func KMSEncryptionConfigured(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Encryption == nil {
		return gemara.Unknown, "Encryption configuration not available", confidence
	}

	if payload.Encryption.SSEAlgorithm == nil {
		return gemara.Unknown, "SSE algorithm not available", confidence
	}

	if *payload.Encryption.SSEAlgorithm != "aws:kms" && *payload.Encryption.SSEAlgorithm != "aws:kms:dsse" {
		return gemara.Failed, "Bucket is not using SSE-KMS encryption", confidence
	}

	if payload.Encryption.KMSMasterKeyID == nil || *payload.Encryption.KMSMasterKeyID == "" {
		return gemara.Failed, "SSE-KMS is configured but no KMS key ID is specified (using AWS-managed key instead of customer-managed key)", confidence
	}

	return gemara.Passed, "Bucket is encrypted with a customer-managed KMS key", confidence
}

// BucketPolicyDeniesUntrustedKMSKeys verifies that the bucket policy denies writes with untrusted KMS keys.
func BucketPolicyDeniesUntrustedKMSKeys(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.BucketPolicy == nil {
		return gemara.Unknown, "Bucket policy data not available", confidence
	}

	if !payload.BucketPolicy.HasKMSKeyRestriction {
		return gemara.Failed, "Bucket policy does not deny writes with untrusted KMS keys", confidence
	}

	return gemara.Passed, "Bucket policy denies writes with untrusted KMS keys", confidence
}

// PreventUntrustedKmsKeysForBucketRead verifies that read requests using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForBucketRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Encryption == nil {
		return gemara.Unknown, "Encryption configuration not available", confidence
	}

	if payload.Encryption.SSEAlgorithm == nil {
		return gemara.Unknown, "SSE algorithm not available", confidence
	}

	if *payload.Encryption.SSEAlgorithm != "aws:kms" && *payload.Encryption.SSEAlgorithm != "aws:kms:dsse" {
		return gemara.Failed, "Bucket is not using SSE-KMS, so KMS key trust cannot be enforced for reads", confidence
	}

	// S3 SSE-KMS decryption uses the key the object was encrypted with.
	// If the bucket policy enforces a specific KMS key on writes, all objects
	// will be encrypted with the trusted key, and reads will inherently use it.
	if payload.BucketPolicy != nil && payload.BucketPolicy.HasKMSKeyRestriction {
		return gemara.Passed, "SSE-KMS is configured and bucket policy restricts KMS key usage on writes, ensuring reads use the trusted key", confidence
	}

	return gemara.NeedsReview, "SSE-KMS is configured but bucket policy does not restrict KMS key usage on writes. Manual verification required to confirm all objects are encrypted with a trusted key", confidence
}

// PreventUntrustedKmsKeysForObjectRead verifies that object read requests using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForObjectRead(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketRead(payloadData)
}

// PreventUntrustedKmsKeysForBucketWrite verifies that write requests using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForBucketWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Encryption == nil {
		return gemara.Unknown, "Encryption configuration not available", confidence
	}

	if payload.Encryption.SSEAlgorithm == nil {
		return gemara.Unknown, "SSE algorithm not available", confidence
	}

	if *payload.Encryption.SSEAlgorithm != "aws:kms" && *payload.Encryption.SSEAlgorithm != "aws:kms:dsse" {
		return gemara.Failed, "Bucket is not using SSE-KMS, so KMS key trust cannot be enforced for writes", confidence
	}

	if payload.BucketPolicy == nil {
		return gemara.Unknown, "Bucket policy data not available", confidence
	}

	if !payload.BucketPolicy.HasKMSKeyRestriction {
		return gemara.Failed, "Bucket policy does not restrict KMS key usage on writes", confidence
	}

	return gemara.Passed, "SSE-KMS is configured and bucket policy restricts writes to trusted KMS key only", confidence
}

// PreventUntrustedKmsKeysForObjectWrite verifies that object write requests using untrusted KMS keys are prevented.
func PreventUntrustedKmsKeysForObjectWrite(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PreventUntrustedKmsKeysForBucketWrite(payloadData)
}

// --- CN02: Uniform Bucket-Level Access ---

// PublicAccessBlockEnabled verifies that all public access block settings are enabled,
// ensuring uniform bucket-level access and preventing object-level ACLs.
func PublicAccessBlockEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.PublicAccessBlock == nil {
		return gemara.Unknown, "Public access block configuration not available", confidence
	}

	if payload.PublicAccessBlock.NotConfigured {
		return gemara.NeedsReview, "The bucket has no public access block of its own. The account's block may cover it, but the plugin does not read that one. Confirm that all settings of the account's block are on, or turn them on for the bucket", confidence
	}

	if payload.PublicAccessBlock.BlockPublicAcls == nil ||
		payload.PublicAccessBlock.BlockPublicPolicy == nil ||
		payload.PublicAccessBlock.IgnorePublicAcls == nil ||
		payload.PublicAccessBlock.RestrictPublicBuckets == nil {
		return gemara.Unknown, "Public access block settings are incomplete", confidence
	}

	var off []string
	for _, setting := range []struct {
		name string
		on   bool
	}{
		{"BlockPublicAcls", *payload.PublicAccessBlock.BlockPublicAcls},
		{"IgnorePublicAcls", *payload.PublicAccessBlock.IgnorePublicAcls},
		{"BlockPublicPolicy", *payload.PublicAccessBlock.BlockPublicPolicy},
		{"RestrictPublicBuckets", *payload.PublicAccessBlock.RestrictPublicBuckets},
	} {
		if !setting.on {
			off = append(off, setting.name)
		}
	}
	if len(off) > 0 {
		return gemara.NeedsReview, "The bucket's public access block does not turn on " + strings.Join(off, ", ") + ". The account's block may, but the plugin does not read that one. Confirm that all settings of the account's block are on, or turn them on for the bucket", confidence
	}

	return gemara.Passed, "All public access block settings are enabled, enforcing uniform bucket-level access", confidence
}

// PublicAccessBlockEnabledForDenial verifies public access block for the denial case of uniform access.
func PublicAccessBlockEnabledForDenial(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return PublicAccessBlockEnabled(payloadData)
}

// --- CN03: Bucket Deletion Recovery ---

// ObjectLockEnabled verifies that Object Lock is enabled on the bucket, allowing recovery after deletion.
func ObjectLockEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.ObjectLock == nil {
		return gemara.Unknown, "Object Lock configuration not available", confidence
	}

	if payload.ObjectLock.Enabled == nil {
		return gemara.Unknown, "Object Lock enabled property not available", confidence
	}

	if !*payload.ObjectLock.Enabled {
		return gemara.Failed, "Object Lock is not enabled on the bucket", confidence
	}

	// Also check versioning since Object Lock requires it
	if payload.Versioning == nil || payload.Versioning.Status == nil || *payload.Versioning.Status != "Enabled" {
		return gemara.Failed, "Object Lock is enabled but versioning is not in Enabled state", confidence
	}

	return gemara.Passed, "Object Lock and versioning are enabled, allowing object recovery after deletion", confidence
}

// RetentionPolicyLocked verifies that the retention policy uses COMPLIANCE mode and cannot be modified.
func RetentionPolicyLocked(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.ObjectLock == nil {
		return gemara.Unknown, "Object Lock configuration not available", confidence
	}

	if payload.ObjectLock.Enabled == nil || !*payload.ObjectLock.Enabled {
		return gemara.Failed, "Object Lock is not enabled", confidence
	}

	if payload.ObjectLock.DefaultRetention == nil {
		return gemara.Unknown, "Default retention configuration not available", confidence
	}

	if payload.ObjectLock.DefaultRetention.Mode == nil {
		return gemara.Unknown, "Retention mode not available", confidence
	}

	if *payload.ObjectLock.DefaultRetention.Mode != "COMPLIANCE" {
		return gemara.Failed, "Retention mode is GOVERNANCE, not COMPLIANCE. GOVERNANCE mode allows privileged users to modify the retention policy", confidence
	}

	return gemara.Passed, "Retention policy uses COMPLIANCE mode, which cannot be modified or overridden", confidence
}

// --- CN04: Default Retention Policy ---

// DefaultRetentionConfigured verifies that Object Lock has a default retention policy.
func DefaultRetentionConfigured(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.ObjectLock == nil {
		return gemara.Unknown, "Object Lock configuration not available", confidence
	}

	if payload.ObjectLock.Enabled == nil || !*payload.ObjectLock.Enabled {
		return gemara.Failed, "Object Lock is not enabled, so objects do not receive a default retention policy", confidence
	}

	if payload.ObjectLock.DefaultRetention == nil {
		return gemara.Failed, "Object Lock is enabled but no default retention policy is configured", confidence
	}

	if payload.ObjectLock.DefaultRetention.Mode == nil {
		return gemara.Failed, "Default retention policy has no mode configured", confidence
	}

	hasDuration := (payload.ObjectLock.DefaultRetention.Days != nil && *payload.ObjectLock.DefaultRetention.Days > 0) ||
		(payload.ObjectLock.DefaultRetention.Years != nil && *payload.ObjectLock.DefaultRetention.Years > 0)

	if !hasDuration {
		return gemara.Failed, "Default retention policy has no retention period configured", confidence
	}

	return gemara.Passed, "Object Lock default retention policy is configured, ensuring all uploaded objects receive a retention policy", confidence
}

// DeletionPreventedByRetention verifies that objects under active retention cannot be deleted.
func DeletionPreventedByRetention(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.ObjectLock == nil {
		return gemara.Unknown, "Object Lock configuration not available", confidence
	}

	if payload.ObjectLock.Enabled == nil || !*payload.ObjectLock.Enabled {
		return gemara.Failed, "Object Lock is not enabled, so retention-based deletion prevention is not active", confidence
	}

	if payload.ObjectLock.DefaultRetention == nil || payload.ObjectLock.DefaultRetention.Mode == nil {
		return gemara.Unknown, "Default retention configuration not available", confidence
	}

	if *payload.ObjectLock.DefaultRetention.Mode == "COMPLIANCE" {
		return gemara.Passed, "Object Lock COMPLIANCE mode prevents deletion of objects under active retention, including by privileged users", confidence
	}

	return gemara.NeedsReview, "Object Lock GOVERNANCE mode is configured. Privileged users with s3:BypassGovernanceRetention permission may be able to delete objects. Manual verification required", confidence
}

// --- CN05: Versioning ---

// VersioningEnabled verifies that versioning is enabled on the bucket.
func VersioningEnabled(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if payload.Versioning.Status == nil {
		return gemara.Unknown, "Versioning status not available", confidence
	}

	if *payload.Versioning.Status != "Enabled" {
		return gemara.Failed, "Versioning is not enabled on the bucket", confidence
	}

	return gemara.Passed, "Versioning is enabled on the bucket", confidence
}

// NewVersionOnModification verifies that modifying an object creates a new version.
func NewVersionOnModification(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil || payload.Versioning.Status == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if *payload.Versioning.Status != "Enabled" {
		return gemara.Failed, "Versioning is not enabled, so new versions cannot be created on modification", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object version sample is available. Manual verification required to confirm that modifying an object creates a new version", confidence
	}
	if sample.ModifiedWithHistory > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d sampled object(s) have both a latest version and noncurrent history, demonstrating modification creates a new version", sample.ModifiedWithHistory), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no modified object with noncurrent versions was observed in the sample. Modify an object and re-run, or verify manually", confidence
}

// PreviousVersionsRecoverable verifies that previous versions of objects can be recovered.
func PreviousVersionsRecoverable(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil || payload.Versioning.Status == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if *payload.Versioning.Status != "Enabled" {
		return gemara.Failed, "Versioning is not enabled, so previous versions cannot be recovered", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object version sample is available. Manual verification required to confirm previous versions are recoverable", confidence
	}
	if sample.NoncurrentCount > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d noncurrent version(s) are present and listable, so previous versions are recoverable", sample.NoncurrentCount), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no noncurrent versions were observed in the sample to demonstrate recoverability. Modify an object and re-run, or verify manually", confidence
}

// VersionsRetainedOnDeletion verifies that versions are retained when an object is deleted.
func VersionsRetainedOnDeletion(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil || payload.Versioning.Status == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	if *payload.Versioning.Status != "Enabled" {
		return gemara.Failed, "Versioning is not enabled, so versions cannot be retained on deletion", confidence
	}

	sample := payload.ObjectVersions
	if sample == nil {
		return gemara.NeedsReview, "Versioning is enabled but no object version sample is available. Manual verification required to confirm versions are retained on deletion", confidence
	}
	if sample.DeleteMarkersRetained > 0 {
		return gemara.Passed, fmt.Sprintf("Versioning is enabled and %d deleted object(s) in the sample have delete markers with data versions still retained, demonstrating versions survive deletion", sample.DeleteMarkersRetained), gemara.High
	}
	return gemara.NeedsReview, "Versioning is enabled but no delete marker with retained versions was observed in the sample. Delete a test object and re-run, or verify manually", confidence
}

// --- CN07: MFA Delete ---

// MfaDeleteEnforced verifies that MFA Delete is enabled and enforced on the bucket.
func MfaDeleteEnforced(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.Versioning == nil {
		return gemara.Unknown, "Versioning data not available", confidence
	}

	// S3 leaves the status out for a bucket that never had MFA Delete.
	if !isEnabled(payload.Versioning.MFADelete) {
		return gemara.Failed, "MFA Delete is not enabled on the bucket. MFA Delete can only be enabled by the root account holder via the AWS CLI", confidence
	}

	return gemara.Passed, "MFA Delete is enabled on the bucket, denying deletion requests without MFA validation", confidence
}

// MfaDeletionLogged verifies that deletion attempts are logged with MFA status.
func MfaDeletionLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}

	if payload.CloudTrail == nil || payload.CloudTrail.DeletionsTrail == "" && payload.CloudTrail.Incomplete {
		return gemara.NeedsReview, "The plugin could not read all CloudTrail trails. Confirm that a running trail logs data events for every object deletion in this bucket", confidence
	}

	if payload.CloudTrail.DeletionsTrail == "" {
		return gemara.Failed, "No running CloudTrail trail logs data events for every object deletion in this bucket, so deletion attempts can go unlogged", confidence
	}

	// CloudTrail logs include all S3 API calls including DeleteObject
	// The logs include authentication details which would show MFA status
	return gemara.Passed, "CloudTrail data events are configured, which logs all deletion attempts including authentication details and MFA validation status", confidence
}

// --- CN08: Presigned URLs ---

// PresignedUrlExpiryReview covers the lifetime of presigned URLs.
func PresignedUrlExpiryReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Whoever signs a URL chooses its lifetime, up to 7 days. Confirm that the bucket policy denies requests with an s3:signatureAge above the organization's maximum")
}

// PresignedUrlScopeReview covers which resource a presigned URL names.
func PresignedUrlScopeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "A presigned URL works only for the request it was signed for, which can name an object or the bucket itself, and a presigned POST can allow every key with a prefix. Confirm that the code that signs URLs names single objects")
}

// PresignedUrlGenerationLogged covers the log entries for signing.
func PresignedUrlGenerationLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "URLs are signed on the client, so AWS can log the use of a presigned URL but not its creation. Confirm that the application that signs URLs logs each one")
}

// PresignedUrlGenerationRestricted covers who may sign URLs.
func PresignedUrlGenerationRestricted(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "IAM has no permission for signing URLs: whoever can make a request can also presign it. Confirm that the bucket policy denies requests with s3:authType set to REST-QUERY-STRING for all but the identities approved to sign URLs")
}

// PresignedUrlSingleMethod reports that the signature covers one HTTP method.
func PresignedUrlSingleMethod(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	if _, message := reusable_steps.VerifyPayload(payloadData); message != "" {
		return gemara.Unknown, message, confidence
	}
	return gemara.Passed, "A presigned URL is signed for one HTTP method, and S3 rejects requests that use another one", gemara.High
}

// --- CN09: Public Access Block ---

// PublicAccessBlocked verifies that the bucket's public access block is fully
// on. S3 then refuses requests that would grant public access.
func PublicAccessBlocked(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.PublicAccessBlock == nil {
		return gemara.NeedsReview, "The plugin could not read the bucket's public access block. Confirm that all of its settings are on", confidence
	}
	result, message, confidence = PublicAccessBlockEnabled(payloadData)
	if result != gemara.Passed {
		return result, message, confidence
	}
	return result, "All settings of the bucket's public access block are on, so S3 refuses policies and ACLs that grant public access and ignores existing ones", gemara.High
}

// PublicAccessBlockChangeReview covers the approval needed to turn the public
// access block off.
func PublicAccessBlockChangeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "Anyone with the s3:PutBucketPublicAccessBlock permission can turn the bucket's public access block off. Confirm that only approved identities have it, and that such a change needs approval")
}

// PublicAccessBlockGuardrailReview covers a guardrail that keeps the public
// access block on.
func PublicAccessBlockGuardrailReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "The plugin does not read AWS Organizations or the account's public access block. Confirm that an S3 policy or service control policy keeps public access blocked, whatever the bucket's own setting")
}

// --- CN10: Storage Class Transitions ---

// TransitionClassesReview lists the classes that lifecycle rules move objects
// to, for comparison with the organization's approved list.
func TransitionClassesReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Lifecycle == nil {
		return gemara.NeedsReview, "The plugin could not read the lifecycle rules. Confirm that they move objects only to approved storage classes", confidence
	}
	if len(payload.Lifecycle.TransitionClasses) == 0 {
		return gemara.NotApplicable, "No enabled lifecycle rule changes the storage class of objects", gemara.High
	}
	return gemara.NeedsReview, "Lifecycle rules move objects to these storage classes: " + strings.Join(payload.Lifecycle.TransitionClasses, ", ") + ". Confirm that the organization approves them", confidence
}

// ManualClassChangeReview covers approval for changing an object's class.
func ManualClassChangeReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "S3 has no separate permission for changing an object's storage class: whoever can overwrite an object can also change its class. Confirm that a policy limits this with the s3:x-amz-storage-class condition key, and that a move to a lower class needs approval")
}

// ClassTransitionsLogged covers the log entries for class changes. CloudTrail
// leaves out what lifecycle rules do, and only server access logs record it.
func ClassTransitionsLogged(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, _ := reusable_steps.VerifyPayload(payloadData)
	message = "A manual change of storage class is an object change, which CloudTrail logs only as a data event. Confirm that CCC.Core.CN04.AR02 passes"
	if payload.Lifecycle == nil || len(payload.Lifecycle.TransitionClasses) > 0 {
		message += ". CloudTrail leaves out the changes that lifecycle rules make, so confirm that server access logs record those. " + accessLogState(payload)
	}
	return manualReview(payloadData, message)
}

// --- CN11: Noncurrent Version Expiry ---

// NoncurrentVersionsExpire verifies that a lifecycle rule deletes noncurrent
// versions after a set time.
func NoncurrentVersionsExpire(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.Lifecycle == nil || payload.Versioning == nil {
		return gemara.NeedsReview, "The plugin could not read the lifecycle rules or the versioning settings. Confirm that a rule deletes noncurrent versions once the organization's retention period has passed", confidence
	}
	if payload.Versioning.Status == nil {
		return gemara.NotApplicable, "The bucket never had versioning, so it has no noncurrent versions", gemara.High
	}
	if days := payload.Lifecycle.NoncurrentExpiryDays; days > 0 {
		return gemara.Passed, fmt.Sprintf("A lifecycle rule deletes every noncurrent version %d day(s) after it became noncurrent", days), gemara.High
	}
	if rules := payload.Lifecycle.OtherNoncurrentExpiryRules; rules > 0 {
		return gemara.NeedsReview, fmt.Sprintf("%d lifecycle rule(s) delete noncurrent versions, but each leaves some out. Confirm that every noncurrent version is deleted once the organization's retention period has passed", rules), confidence
	}
	return gemara.Failed, "The bucket has or had versioning, but no lifecycle rule deletes noncurrent versions, so they are kept forever", gemara.High
}

// --- CN12: CORS Origins ---

// matchesEveryHost reports whether the wildcard in an allowed origin stands for
// the whole host, as in *, http* and https://*:8443. S3 allows one wildcard
// anywhere in an origin.
func matchesEveryHost(origin string) bool {
	before, after, found := strings.Cut(strings.ToLower(origin), "*")
	if !found || !strings.HasPrefix("http://", before) && !strings.HasPrefix("https://", before) {
		return false
	}
	port, hasPort := strings.CutPrefix(after, ":")
	return after == "" || hasPort && strings.Trim(port, "0123456789") == ""
}

// CorsWildcardOriginAbsent verifies that no CORS rule allows every origin.
func CorsWildcardOriginAbsent(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.CORS == nil {
		return gemara.NeedsReview, "The plugin could not read the CORS rules. Confirm that none allow every origin", confidence
	}
	if len(payload.CORS.AllowedOrigins) == 0 {
		return gemara.NotApplicable, "The bucket has no CORS rules that allow an origin", gemara.High
	}
	var wildcards []string
	for _, origin := range payload.CORS.AllowedOrigins {
		if matchesEveryHost(origin) {
			return gemara.Failed, "A CORS rule on the bucket allows every origin (" + origin + ")", gemara.High
		}
		if strings.Contains(origin, "*") {
			wildcards = append(wildcards, origin)
		}
	}
	if len(wildcards) > 0 {
		return gemara.NeedsReview, "CORS rules on the bucket allow origins with a wildcard: " + strings.Join(wildcards, ", ") + ". The wildcard can match more than subdomains, as in *example.com. Confirm that only approved origins match", confidence
	}
	return gemara.Passed, "No CORS rule on the bucket allows every origin. Allowed: " + strings.Join(payload.CORS.AllowedOrigins, ", "), gemara.High
}

// CorsOriginsReview lists the allowed origins, for comparison with the
// organization's allowlist.
func CorsOriginsReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	result, message, confidence = CorsWildcardOriginAbsent(payloadData)
	if result != gemara.Passed {
		return result, message, confidence
	}
	return gemara.NeedsReview, message + ". Confirm that they are on the organization's allowlist", gemara.Undetermined
}

// --- CN13: Retention Lock Period ---

// RetentionLockPeriodReview reports the default retention period, for
// comparison with the organization's maximum.
func RetentionLockPeriodReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	payload, message := reusable_steps.VerifyPayload(payloadData)
	if message != "" {
		return gemara.Unknown, message, confidence
	}
	if payload.ObjectLock != nil && payload.ObjectLock.Enabled != nil && !*payload.ObjectLock.Enabled {
		return gemara.NotApplicable, "Object Lock is not enabled, so nothing in the bucket can be locked", gemara.High
	}
	return gemara.NeedsReview, "The bucket has " + objectLockState(payload) + ". Objects can also have a retention of their own, which the plugin does not read. Confirm that no COMPLIANCE retention is longer than the organization's maximum", confidence
}

// --- CN14: Organization-Owned Buckets ---

// BucketOwnerReview covers requests from inside the trust perimeter to buckets
// of other organizations.
func BucketOwnerReview(payloadData any) (result gemara.Result, message string, confidence gemara.ConfidenceLevel) {
	return manualReview(payloadData, "This is about requests from the organization's networks and identities to other buckets, which this bucket's settings do not show. Confirm that VPC endpoint policies or service control policies keep them to approved accounts, for example with an aws:ResourceOrgID condition")
}
