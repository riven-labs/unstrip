// Builds AWS SDK clients for S3, EC2, IAM and STS. Built for the rule tests,
// never run.
package main

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func main() {
	cfg := aws.Config{Region: "us-east-1"}
	ctx := context.Background()
	fmt.Println(s3.NewFromConfig(cfg).ListBuckets(ctx, &s3.ListBucketsInput{}))
	fmt.Println(ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{}))
	fmt.Println(iam.NewFromConfig(cfg).ListUsers(ctx, &iam.ListUsersInput{}))
	fmt.Println(sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}))
}
