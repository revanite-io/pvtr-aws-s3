package data

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// ACLData describes how the bucket uses access control lists.
type ACLData struct {
	// True when Object Ownership turns off the ACLs of the bucket and its objects
	Disabled bool
	// Grants in the bucket's own ACL to everyone or to every AWS account
	PublicGrants []ACLGrant
}

// ACLGrant is an entry in an ACL.
type ACLGrant struct {
	Grantee    string // "AllUsers" or "AuthenticatedUsers"
	Permission string // "READ", "WRITE", "READ_ACP", "WRITE_ACP" or "FULL_CONTROL"
}

// LifecycleData summarizes the enabled lifecycle rules.
type LifecycleData struct {
	// Storage classes the rules move objects or their noncurrent versions to
	TransitionClasses []string
	// Days after which a rule deletes every noncurrent version, or 0 if none does
	NoncurrentExpiryDays int32
	// Rules that delete only some noncurrent versions
	OtherNoncurrentExpiryRules int
}

// CORSData contains the origins that the bucket's CORS rules allow.
type CORSData struct {
	AllowedOrigins []string
}

// ReplicationData contains the enabled replication rules.
type ReplicationData struct {
	Rules []ReplicationRule
}

// ReplicationRule is a rule that copies new objects to another bucket.
type ReplicationRule struct {
	DestinationBucket string // ARN
	MetricsEnabled    bool
}

// isNotConfigured reports whether S3 answered that the bucket does not have the
// requested configuration, as opposed to a request that failed.
func isNotConfigured(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}

func fetchACL(ctx context.Context, client S3Client, bucketName string) *ACLData {
	resp, err := client.GetBucketAcl(ctx, &s3.GetBucketAclInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	acl := &ACLData{}
	for _, grant := range resp.Grants {
		if grant.Grantee == nil || grant.Grantee.URI == nil {
			continue
		}
		grantee, isGlobal := strings.CutPrefix(*grant.Grantee.URI, "http://acs.amazonaws.com/groups/global/")
		if isGlobal {
			acl.PublicGrants = append(acl.PublicGrants, ACLGrant{Grantee: grantee, Permission: string(grant.Permission)})
		}
	}

	// A bucket without ownership controls uses ACLs, and so does one whose
	// controls cannot be read, as far as the plugin knows.
	ownership, err := client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
		Bucket: &bucketName,
	})
	if err == nil && ownership.OwnershipControls != nil {
		acl.Disabled = slices.ContainsFunc(ownership.OwnershipControls.Rules, func(rule s3types.OwnershipControlsRule) bool {
			return rule.ObjectOwnership == s3types.ObjectOwnershipBucketOwnerEnforced
		})
	}
	return acl
}

func fetchLifecycle(ctx context.Context, client S3Client, bucketName string) *LifecycleData {
	resp, err := client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
		Bucket: &bucketName,
	})
	if isNotConfigured(err, "NoSuchLifecycleConfiguration") {
		return &LifecycleData{}
	}
	if err != nil {
		return nil
	}

	lifecycle := &LifecycleData{}
	for _, rule := range resp.Rules {
		if rule.Status != s3types.ExpirationStatusEnabled {
			continue
		}
		for _, transition := range rule.Transitions {
			lifecycle.TransitionClasses = append(lifecycle.TransitionClasses, string(transition.StorageClass))
		}
		for _, transition := range rule.NoncurrentVersionTransitions {
			lifecycle.TransitionClasses = append(lifecycle.TransitionClasses, string(transition.StorageClass))
		}

		expiry := rule.NoncurrentVersionExpiration
		if expiry == nil || expiry.NoncurrentDays == nil {
			continue
		}
		if !coversEveryObject(rule) || expiry.NewerNoncurrentVersions != nil {
			lifecycle.OtherNoncurrentExpiryRules++
			continue
		}
		// With several rules, the one with the shortest period deletes first.
		if lifecycle.NoncurrentExpiryDays == 0 || *expiry.NoncurrentDays < lifecycle.NoncurrentExpiryDays {
			lifecycle.NoncurrentExpiryDays = *expiry.NoncurrentDays
		}
	}
	slices.Sort(lifecycle.TransitionClasses)
	lifecycle.TransitionClasses = slices.Compact(lifecycle.TransitionClasses)
	return lifecycle
}

// coversEveryObject reports whether a lifecycle rule applies to the whole bucket.
func coversEveryObject(rule s3types.LifecycleRule) bool {
	if rule.Prefix != nil && *rule.Prefix != "" { //nolint:staticcheck // older rules still use it
		return false
	}
	filter := rule.Filter
	if filter == nil {
		return true
	}
	return filter.And == nil && filter.Tag == nil && filter.ObjectSizeGreaterThan == nil && filter.ObjectSizeLessThan == nil &&
		(filter.Prefix == nil || *filter.Prefix == "")
}

func fetchCORS(ctx context.Context, client S3Client, bucketName string) *CORSData {
	resp, err := client.GetBucketCors(ctx, &s3.GetBucketCorsInput{
		Bucket: &bucketName,
	})
	if isNotConfigured(err, "NoSuchCORSConfiguration") {
		return &CORSData{}
	}
	if err != nil {
		return nil
	}

	cors := &CORSData{}
	for _, rule := range resp.CORSRules {
		cors.AllowedOrigins = append(cors.AllowedOrigins, rule.AllowedOrigins...)
	}
	slices.Sort(cors.AllowedOrigins)
	cors.AllowedOrigins = slices.Compact(cors.AllowedOrigins)
	return cors
}

func fetchReplication(ctx context.Context, client S3Client, bucketName string) *ReplicationData {
	resp, err := client.GetBucketReplication(ctx, &s3.GetBucketReplicationInput{
		Bucket: &bucketName,
	})
	if isNotConfigured(err, "ReplicationConfigurationNotFoundError") {
		return &ReplicationData{}
	}
	if err != nil || resp.ReplicationConfiguration == nil {
		return nil
	}

	replication := &ReplicationData{}
	for _, rule := range resp.ReplicationConfiguration.Rules {
		if rule.Status != s3types.ReplicationRuleStatusEnabled || rule.Destination == nil || rule.Destination.Bucket == nil {
			continue
		}
		metrics := rule.Destination.Metrics
		replication.Rules = append(replication.Rules, ReplicationRule{
			DestinationBucket: *rule.Destination.Bucket,
			MetricsEnabled:    metrics != nil && metrics.Status == s3types.MetricsStatusEnabled,
		})
	}
	return replication
}
