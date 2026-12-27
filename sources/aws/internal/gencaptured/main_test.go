package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The committed captured actions file is what go generate writes now, and skips the schema's own actions.
func TestCommittedFileIsCurrent(t *testing.T) {
	own, err := os.ReadFile("../../schema/v1/schema.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want, err := Render(own)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../schema/v1/captured.actions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("sources/aws/schema/v1/captured.actions.yaml is stale: run go generate ./...")
	}
	for _, own := range []string{"aws.ssm.GetParameter:", "aws.s3.ListBuckets:", "aws.ssm.DescribeParameters:"} {
		if strings.Contains(string(got), "  "+own) {
			t.Errorf("%s is the schema's own action, yet listed", own)
		}
	}
	if !strings.Contains(string(got), "  aws.ecr.BatchGetImage:") {
		t.Error("aws.ecr.BatchGetImage is not listed")
	}
	if _, err := Render([]byte("actions: [")); err == nil {
		t.Error("a broken schema renders")
	}
}

// run writes Render's file, and fails on a missing schema or a bad flag.
func TestRun(t *testing.T) {
	out := t.TempDir() + "/captured.actions.yaml"
	if err := run([]string{"-out", out, "-schema", "../../schema/v1/schema.yaml"}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	want, _ := os.ReadFile("../../schema/v1/captured.actions.yaml")
	if !bytes.Equal(got, want) {
		t.Error("run wrote another file than the committed one")
	}
	if err := run([]string{"-schema", t.TempDir() + "/none.yaml"}); err == nil {
		t.Error("a missing schema is no error")
	}
	if err := run([]string{"-nope"}); err == nil {
		t.Error("an unknown flag is no error")
	}
}
