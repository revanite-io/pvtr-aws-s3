package data

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var errDenied = errors.New("access denied")

func TestFetchACL(t *testing.T) {
	const groups = "http://acs.amazonaws.com/groups/"
	acl := &s3.GetBucketAclOutput{Grants: []s3types.Grant{
		{Permission: s3types.PermissionFullControl, Grantee: &s3types.Grantee{Type: s3types.TypeCanonicalUser, ID: ptr("owner")}},
		{Permission: s3types.PermissionRead, Grantee: &s3types.Grantee{Type: s3types.TypeGroup, URI: ptr(groups + "global/AllUsers")}},
		{Permission: s3types.PermissionWrite, Grantee: &s3types.Grantee{Type: s3types.TypeGroup, URI: ptr(groups + "global/AuthenticatedUsers")}},
		{Permission: s3types.PermissionWrite, Grantee: &s3types.Grantee{Type: s3types.TypeGroup, URI: ptr(groups + "s3/LogDelivery")}},
		{Permission: s3types.PermissionRead},
	}}
	ownership := func(ownership s3types.ObjectOwnership) *s3.GetBucketOwnershipControlsOutput {
		return &s3.GetBucketOwnershipControlsOutput{OwnershipControls: &s3types.OwnershipControls{Rules: []s3types.OwnershipControlsRule{{ObjectOwnership: ownership}}}}
	}
	grants := []ACLGrant{{"AllUsers", "READ"}, {"AuthenticatedUsers", "WRITE"}}
	tests := []struct {
		name   string
		client *mockS3Client
		want   *ACLData
	}{
		{"ACLs off", &mockS3Client{aclResp: acl, ownershipResp: ownership(s3types.ObjectOwnershipBucketOwnerEnforced)}, &ACLData{Disabled: true, PublicGrants: grants}},
		{"ACLs on", &mockS3Client{aclResp: acl, ownershipResp: ownership(s3types.ObjectOwnershipObjectWriter)}, &ACLData{PublicGrants: grants}},
		{"no ownership controls", &mockS3Client{aclResp: acl, ownershipErr: notConfigured("OwnershipControlsNotFoundError")}, &ACLData{PublicGrants: grants}},
		{"unreadable", &mockS3Client{aclErr: errDenied}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fetchACL(context.Background(), tt.client, "b"); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFetchLifecycle(t *testing.T) {
	expire := func(days int32, filter *s3types.LifecycleRuleFilter) s3types.LifecycleRule {
		return s3types.LifecycleRule{
			Status:                      s3types.ExpirationStatusEnabled,
			Filter:                      filter,
			NoncurrentVersionExpiration: &s3types.NoncurrentVersionExpiration{NoncurrentDays: &days},
		}
	}
	change := func(rule s3types.LifecycleRule, change func(*s3types.LifecycleRule)) s3types.LifecycleRule {
		change(&rule)
		return rule
	}
	moves := s3types.LifecycleRule{
		Status: s3types.ExpirationStatusEnabled,
		Transitions: []s3types.Transition{
			{StorageClass: s3types.TransitionStorageClassStandardIa}, {StorageClass: s3types.TransitionStorageClassGlacier},
		},
		NoncurrentVersionTransitions: []s3types.NoncurrentVersionTransition{{StorageClass: s3types.TransitionStorageClassGlacier}},
	}
	disable := func(rule *s3types.LifecycleRule) { rule.Status = s3types.ExpirationStatusDisabled }

	tests := []struct {
		name  string
		rules []s3types.LifecycleRule
		want  LifecycleData
	}{
		{"classes", []s3types.LifecycleRule{moves}, LifecycleData{TransitionClasses: []string{"GLACIER", "STANDARD_IA"}}},
		{"disabled rules", []s3types.LifecycleRule{change(moves, disable), change(expire(1, nil), disable)}, LifecycleData{}},
		{"no filter", []s3types.LifecycleRule{expire(30, nil)}, LifecycleData{NoncurrentExpiryDays: 30}},
		{"empty filter", []s3types.LifecycleRule{expire(30, &s3types.LifecycleRuleFilter{})}, LifecycleData{NoncurrentExpiryDays: 30}},
		{"empty prefix", []s3types.LifecycleRule{expire(30, &s3types.LifecycleRuleFilter{Prefix: ptr("")})}, LifecycleData{NoncurrentExpiryDays: 30}},
		{"shortest period", []s3types.LifecycleRule{expire(30, nil), expire(7, nil), expire(90, nil)}, LifecycleData{NoncurrentExpiryDays: 7}},
		{"rules for some objects", []s3types.LifecycleRule{
			expire(1, &s3types.LifecycleRuleFilter{Prefix: ptr("logs/")}),
			expire(1, &s3types.LifecycleRuleFilter{Tag: &s3types.Tag{}}),
			expire(1, &s3types.LifecycleRuleFilter{ObjectSizeLessThan: ptr(int64(1))}),
			expire(1, &s3types.LifecycleRuleFilter{ObjectSizeGreaterThan: ptr(int64(1))}),
			expire(1, &s3types.LifecycleRuleFilter{And: &s3types.LifecycleRuleAndOperator{}}),
			change(expire(1, nil), func(rule *s3types.LifecycleRule) { rule.Prefix = ptr("logs/") }), //nolint:staticcheck // older rules still use it
			change(expire(1, nil), func(rule *s3types.LifecycleRule) {
				rule.NoncurrentVersionExpiration.NewerNoncurrentVersions = ptr(int32(3))
			}),
		}, LifecycleData{OtherNoncurrentExpiryRules: 7}},
		{"no days", []s3types.LifecycleRule{change(expire(1, nil), func(rule *s3types.LifecycleRule) {
			rule.NoncurrentVersionExpiration = &s3types.NoncurrentVersionExpiration{}
		})}, LifecycleData{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &mockS3Client{lifecycleResp: &s3.GetBucketLifecycleConfigurationOutput{Rules: tt.rules}}
			if got := fetchLifecycle(context.Background(), client, "b"); !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("got %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestFetchCORS(t *testing.T) {
	client := &mockS3Client{corsResp: &s3.GetBucketCorsOutput{CORSRules: []s3types.CORSRule{
		{AllowedOrigins: []string{"https://b.example", "https://a.example"}}, {AllowedOrigins: []string{"https://a.example"}},
	}}}
	want := &CORSData{AllowedOrigins: []string{"https://a.example", "https://b.example"}}
	if got := fetchCORS(context.Background(), client, "b"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestFetchReplication(t *testing.T) {
	rule := func(status s3types.ReplicationRuleStatus, metrics *s3types.Metrics) s3types.ReplicationRule {
		return s3types.ReplicationRule{Status: status, Destination: &s3types.Destination{Bucket: ptr("arn:aws:s3:::copy"), Metrics: metrics}}
	}
	client := &mockS3Client{replicationResp: &s3.GetBucketReplicationOutput{ReplicationConfiguration: &s3types.ReplicationConfiguration{Rules: []s3types.ReplicationRule{
		rule(s3types.ReplicationRuleStatusEnabled, &s3types.Metrics{Status: s3types.MetricsStatusEnabled}),
		rule(s3types.ReplicationRuleStatusEnabled, &s3types.Metrics{Status: s3types.MetricsStatusDisabled}),
		rule(s3types.ReplicationRuleStatusEnabled, nil),
		rule(s3types.ReplicationRuleStatusDisabled, nil),
	}}}}
	want := &ReplicationData{Rules: []ReplicationRule{{"arn:aws:s3:::copy", true}, {"arn:aws:s3:::copy", false}, {"arn:aws:s3:::copy", false}}}
	if got := fetchReplication(context.Background(), client, "b"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// TestNotConfiguredIsNotUnreadable checks that a setting the bucket does not
// have is known to be absent, while a failed request leaves it unknown.
func TestNotConfiguredIsNotUnreadable(t *testing.T) {
	ctx := context.Background()
	off := false
	absent := &mockS3Client{
		lifecycleErr:    notConfigured("NoSuchLifecycleConfiguration"),
		corsErr:         notConfigured("NoSuchCORSConfiguration"),
		replicationErr:  notConfigured("ReplicationConfigurationNotFoundError"),
		publicAccessErr: notConfigured("NoSuchPublicAccessBlockConfiguration"),
	}
	if got := fetchLifecycle(ctx, absent, "b"); !reflect.DeepEqual(got, &LifecycleData{}) {
		t.Errorf("lifecycle: got %+v", got)
	}
	if got := fetchCORS(ctx, absent, "b"); !reflect.DeepEqual(got, &CORSData{}) {
		t.Errorf("CORS: got %+v", got)
	}
	if got := fetchReplication(ctx, absent, "b"); !reflect.DeepEqual(got, &ReplicationData{}) {
		t.Errorf("replication: got %+v", got)
	}
	if got := fetchPublicAccessBlock(ctx, absent, "b"); !reflect.DeepEqual(got, &PublicAccessBlockData{NotConfigured: true, BlockPublicAcls: &off, BlockPublicPolicy: &off, IgnorePublicAcls: &off, RestrictPublicBuckets: &off}) {
		t.Errorf("public access block: got %+v", got)
	}

	denied := &mockS3Client{lifecycleErr: errDenied, corsErr: errDenied, replicationErr: errDenied, publicAccessErr: errDenied}
	if fetchLifecycle(ctx, denied, "b") != nil || fetchCORS(ctx, denied, "b") != nil ||
		fetchReplication(ctx, denied, "b") != nil || fetchPublicAccessBlock(ctx, denied, "b") != nil {
		t.Error("a failed request should leave the setting unknown")
	}
}

func TestFetchCloudTrail(t *testing.T) {
	trail := cloudtrailtypes.Trail{TrailARN: ptr("arn:t"), S3BucketName: ptr("trail-logs"), HomeRegion: ptr("eu-west-1")}
	describe := &cloudtrail.DescribeTrailsOutput{TrailList: []cloudtrailtypes.Trail{{}, trail, trail}}
	selectors := func(readWrite cloudtrailtypes.ReadWriteType) *cloudtrail.GetEventSelectorsOutput {
		return &cloudtrail.GetEventSelectorsOutput{EventSelectors: []cloudtrailtypes.EventSelector{{
			ReadWriteType: readWrite,
			DataResources: []cloudtrailtypes.DataResource{{Type: ptr("AWS::S3::Object"), Values: []string{"arn:aws:s3"}}},
		}}}
	}
	// in describes the trail as one of another region.
	in := func(homeRegion *string, multiRegion *bool) *mockCloudTrailClient {
		moved := trail
		moved.HomeRegion, moved.IsMultiRegionTrail = homeRegion, multiRegion
		return &mockCloudTrailClient{
			describeResp:  &cloudtrail.DescribeTrailsOutput{TrailList: []cloudtrailtypes.Trail{moved}},
			selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeAll),
		}
	}
	logs := []string{"trail-logs"}
	all := &CloudTrailData{DeletionsTrail: "arn:t", WritesTrail: "arn:t", ReadsTrail: "arn:t", LogBuckets: logs}
	tests := []struct {
		name   string
		client *mockCloudTrailClient
		want   *CloudTrailData
	}{
		{"all events", &mockCloudTrailClient{describeResp: describe, selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeAll)},
			all},
		{"another region", in(ptr("us-east-1"), ptr(false)), &CloudTrailData{LogBuckets: logs}},
		{"another region, scope unknown", in(ptr("us-east-1"), nil), &CloudTrailData{LogBuckets: logs}},
		{"multi-region trail of another region", in(ptr("us-east-1"), ptr(true)), all},
		{"region unknown", in(nil, nil), &CloudTrailData{LogBuckets: logs}},
		{"writes", &mockCloudTrailClient{describeResp: describe, selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeWriteOnly)},
			&CloudTrailData{DeletionsTrail: "arn:t", WritesTrail: "arn:t", LogBuckets: logs}},
		{"reads", &mockCloudTrailClient{describeResp: describe, selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeReadOnly)},
			&CloudTrailData{ReadsTrail: "arn:t", LogBuckets: logs}},
		{"stopped", &mockCloudTrailClient{describeResp: describe, selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeAll), stopped: true},
			&CloudTrailData{}},
		{"status unreadable", &mockCloudTrailClient{describeResp: describe, selectorsResp: selectors(cloudtrailtypes.ReadWriteTypeAll), statusErr: errDenied},
			&CloudTrailData{Incomplete: true}},
		{"selectors unreadable", &mockCloudTrailClient{describeResp: describe, selectorsErr: errDenied},
			&CloudTrailData{LogBuckets: logs, Incomplete: true}},
		{"trails unreadable", &mockCloudTrailClient{describeErr: errDenied}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fetchCloudTrail(context.Background(), tt.client, "b", "eu-west-1"); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
