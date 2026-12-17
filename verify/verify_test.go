// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edgelesssys/go-tdx-guest/abi"
	"github.com/edgelesssys/go-tdx-guest/pcs"
	pb "github.com/edgelesssys/go-tdx-guest/proto/tdx"
	testcases "github.com/edgelesssys/go-tdx-guest/testing"
	"github.com/edgelesssys/go-tdx-guest/testing/testdata"
	"github.com/edgelesssys/go-tdx-guest/verify/trust"
	"github.com/google/go-cmp/cmp"
	"github.com/google/logger"
)

var (
	// Adjust currentTime to compare against so that the validity with respect to time is always true.
	currentTime = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

	// Adjust futureTime to compare against so that the validity with respect to time fails.
	futureTime = time.Date(2053, time.July, 1, 1, 0, 0, 0, time.UTC)
)

func testTimeSet(timestamp time.Time) *TimeSet {
	return &TimeSet{
		PckCertChain: timestamp,
		TcbInfo:      timestamp,
		QeIdentity:   timestamp,
		PckCrl:       timestamp,
		RootCaCrl:    timestamp,
	}
}

func setTcbSvnValues(sgxSvn byte, tdxSvn byte, tdxTcbcomponents *[]pcs.TcbComponent, sgxTcbcomponents *[]pcs.TcbComponent) {
	sgxComponents := *sgxTcbcomponents
	tdxComponents := *tdxTcbcomponents
	for i := 0; i < len(sgxComponents); i++ {
		sgxComponents[i].Svn = sgxSvn
		tdxComponents[i].Svn = tdxSvn
	}
}

func TestMain(m *testing.M) {
	logger.Init("VerifyTestLog", false, false, os.Stderr)
	os.Exit(m.Run())
}

func TestParsePckChain(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractChainFromQuote(quote); err != nil {
		t.Fatal(err)
	}

	certChain := quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain
	certChain = append(certChain, 0)
	quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain = certChain
	if _, err := ExtractChainFromQuote(quote); err != nil {
		t.Error(err)
	}

	certChain[len(certChain)-1] = 1
	quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain = certChain
	if _, err := ExtractChainFromQuote(quote); err == nil {
		t.Error("Expected error but got none")
	}
}

func TestPckCertificateExtensions(t *testing.T) {
	testcases := []struct {
		name       string
		rawQuote   []byte
		ppidBytes  []byte
		fmspcBytes []byte
		pceIDBytes []byte
		piidBytes  []byte
		tcb        *pcs.PckCertTCB
		config     pcs.PckCertConfiguration
	}{
		{
			name:       "TDX Prod Quote",
			rawQuote:   testdata.RawQuote,
			ppidBytes:  []byte{8, 157, 223, 219, 156, 3, 89, 200, 42, 59, 199, 113, 146, 57, 87, 78},
			fmspcBytes: []byte{80, 128, 111, 0, 0, 0},
			pceIDBytes: []byte{0, 0},
			piidBytes:  []byte{140, 49, 77, 23, 210, 5, 223, 175, 203, 236, 187, 0, 252, 135, 239, 247},
			tcb: &pcs.PckCertTCB{
				PCESvn:           11,
				CPUSvn:           []byte{3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0},
				CPUSvnComponents: []byte{3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0},
			},
			config: pcs.PckCertConfiguration{
				DynamicPlatform: true,
				CachedKeys:      false,
				SMTEnabled:      true,
			},
		},
		{
			name:       "TDX Prod Quote V5",
			rawQuote:   testdata.RawQuoteV5,
			ppidBytes:  []byte{39, 52, 182, 84, 245, 83, 89, 104, 151, 234, 173, 251, 86, 103, 169, 84},
			fmspcBytes: []byte{144, 192, 111, 0, 0, 0},
			pceIDBytes: []byte{0, 0},
			piidBytes:  []byte{5, 109, 3, 80, 37, 9, 136, 128, 138, 157, 9, 16, 63, 62, 84, 213},
			tcb: &pcs.PckCertTCB{
				PCESvn:           13,
				CPUSvn:           []byte{4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0},
				CPUSvnComponents: []byte{4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0},
			},
			config: pcs.PckCertConfiguration{
				DynamicPlatform: true,
				CachedKeys:      true,
				SMTEnabled:      true,
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			quote, err := abi.QuoteToProto(tc.rawQuote)
			if err != nil {
				t.Fatal(err)
			}
			chain, err := ExtractChainFromQuote(quote)
			if err != nil {
				t.Fatal(err)
			}
			pckExt := &pcs.PckExtensions{}
			pckExt.PPID = hex.EncodeToString(tc.ppidBytes)
			pckExt.FMSPC = hex.EncodeToString(tc.fmspcBytes)
			pckExt.PCEID = hex.EncodeToString(tc.pceIDBytes)
			pckExt.PIID = hex.EncodeToString(tc.piidBytes)
			pckExt.TCB = *tc.tcb
			pckExt.SGXType = pcs.SGXTypeScalable
			pckExt.Configuration = tc.config
			ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
			if err != nil {
				t.Fatal(err)
			}

			if !cmp.Equal(ext, pckExt) {
				t.Errorf("PCK certificate's extension(%v), does not match with expected extension(%v)", ext, pckExt)
			}
		})
	}
}

func TestVerifyPckChainWithoutRevocation(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyEvidence(quote, &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerifyPckChainWithoutRevocation(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	wantErr := "error verifying PCK Certificate: x509: certificate has expired or is not yet valid: current time 2053-07-01T01:00:00Z is after 2029-09-20T13:20:31Z (true)"
	if err := verifyEvidence(quote, &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(futureTime)}); err == nil || err.Error() != wantErr {
		t.Errorf("Certificates Expired: verifyEvidence() = %v. Want error: %v.", err, wantErr)
	}
}

func TestVerifyPckLeafCertificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	pckLeafCert := pckChain.PCKCertificate
	opts := &Options{CheckRevocations: false, GetCollateral: false, TrustedRoots: nil, chain: pckChain}
	chains, err := pckLeafCert.Verify(x509Options(opts.TrustedRoots, pckChain.IntermediateCertificate, currentTime))

	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 {
		t.Fatalf("x509 verification returned %d chains, want 1", len(chains))
	}
	if len(chains[0]) != 3 {
		t.Fatalf("x509 verification returned a chain of length %d, want length 3", len(chains[0]))
	}
	if !chains[0][0].Equal(pckChain.PCKCertificate) {
		t.Errorf("PCK verification chain did not start with the PCK Leaf certificate: %v", chains[0][0])
	}
	if !chains[0][1].Equal(pckChain.IntermediateCertificate) {
		t.Errorf("PCK verification chain did not step to with the Intermediate CA certificate: %v", chains[0][1])
	}
	if !chains[0][2].Equal(trustedRootCertificate) {
		t.Errorf("PCK verification chain did not end with the Trusted Root certificate: %v", chains[0][2])
	}
}

func TestValidateX509Certificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateX509Cert(pckChain.PCKCertificate, 3, x509.ECDSAWithSHA256, x509.ECDSA, "P-256"); err != nil {
		t.Error(err)
	}
}

func TestNegativeValidateX509Certificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}

	type input struct {
		cert               *x509.Certificate
		version            int
		signatureAlgorithm x509.SignatureAlgorithm
		publicKeyAlgorithm x509.PublicKeyAlgorithm
		curve              string
	}
	tests := []struct {
		name    string
		input   input
		wantErr string
	}{
		{
			name: "Version Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            4,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-256",
			},
			wantErr: "certificate's version found 3. Expected 4",
		},
		{
			name: "Signature Algorithm Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA1,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-256",
			},
			wantErr: "certificate's signature algorithm found ECDSA-SHA256. Expected ECDSA-SHA1",
		},
		{
			name: "Public Key Algorithm Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.Ed25519,
				curve:              "P-256",
			},
			wantErr: "certificate's public Key algorithm found ECDSA. Expected Ed25519",
		},
		{
			name: "Public Key Curve Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-300",
			},
			wantErr: `certificate's public key curve is "P-256". Expected "P-300"`,
		},
	}

	for _, tc := range tests {
		if err := validateX509Cert(tc.input.cert, tc.input.version, tc.input.signatureAlgorithm, tc.input.publicKeyAlgorithm, tc.input.curve); err == nil || err.Error() != tc.wantErr {
			t.Errorf("%s: validateX509Cert() = %v. Want error %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestRawQuoteVerifyWithoutCollateral(t *testing.T) {
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err != nil {
				t.Errorf("%s() returned unexpected error: %v", name, err)
			}
		})
	}
}

func TestRawQuoteV5VerifyWithoutCollateral(t *testing.T) {
	currentTime := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuoteV5, options); err != nil {
				t.Errorf("%s() returned unexpected error: %v", name, err)
			}
		})
	}
}

func TestRawQuoteVerifyWithoutCollateralAndCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	if err := RawTdxQuoteContext(ctx, testdata.RawQuote, options); err != nil {
		t.Errorf("cancelled context caused error even though GetCollateral=false: %v", err)
	}
}

func TestVerifyQuoteV4(t *testing.T) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("Quote is not a QuoteV4")
	}
	pckChain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	options := &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}
	if err := verifyQuote(quote, options); err != nil {
		t.Error(err)
	}
}

func TestVerifyQuoteV5(t *testing.T) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("Quote is not a QuoteV5")
	}
	pckChain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	currentTime := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	options := &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}
	if err := verifyQuote(quote, options); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerification(t *testing.T) {
	tests := []struct {
		name        string
		changeIndex int
		changeValue byte
		wantErr     string
	}{
		{
			name:        "Version byte Changed",
			changeIndex: 0x00,
			changeValue: 3,
			wantErr:     "could not convert raw bytes to Quote: quote format not supported",
		},
		{
			name:        "Signed data size byte Changed",
			changeIndex: 0x278,
			changeValue: 0x10,
			wantErr:     "could not convert raw bytes to Quote: size of certificate data is 0xf8a. Expected size 0x1045",
		},
		{
			name:        "Certificate chain byte Changed",
			changeIndex: 0x1343,
			changeValue: 0x32,
			wantErr:     ErrPCKCertChainInvalid.Error(),
		},
		{
			name:        "Root Certificate byte Changed",
			changeIndex: 0x1329,
			changeValue: 0x32,
			wantErr:     "unable to validate root cert: certificate signature verification using parent certificate failed: x509: ECDSA verification failure",
		},
		{
			name:        "Intermediate Certificate byte Changed",
			changeIndex: 0xF5F,
			changeValue: 0x32,
			wantErr:     `unable to validate Intermediate CA certificate: certificate signature verification using parent certificate failed: x509: ECDSA verification failure`,
		},
		{
			name:        "PCK Certificate byte Changed",
			changeIndex: 0xB77,
			changeValue: 0x32,
			wantErr:     `unable to validate PCK leaf certificate: certificate signature verification using parent certificate failed: x509: ECDSA verification failure`,
		},
		{
			name:        "Header Byte Changed",
			changeIndex: 0x1E,
			changeValue: 0x32,
			wantErr:     "unable to verify message digest using quote's signature and ecdsa attestation key",
		},
		{
			name:        "TD Quote Body Changed",
			changeIndex: 0x3C,
			changeValue: 0x32,
			wantErr:     "unable to verify message digest using quote's signature and ecdsa attestation key",
		},
	}
	options := &Options{CheckRevocations: false, GetCollateral: false, TrustedRoots: nil, Now: testTimeSet(currentTime)}
	rawQuote := make([]byte, len(testdata.RawQuote))

	for _, tc := range tests {
		copy(rawQuote, testdata.RawQuote)
		rawQuote[tc.changeIndex] = tc.changeValue
		if err := RawTdxQuote(rawQuote, options); err == nil || err.Error() != tc.wantErr {
			t.Errorf("%s: RawTdxQuote() = %v. Want error %v", tc.name, err, tc.wantErr)
		}
	}
}

// fetchTestCollateral fetches and parses the sample collateral.
func fetchTestCollateral(t *testing.T, fmspc string) *Collateral {
	t.Helper()
	raw, err := obtainCollateral(context.Background(), fmspc, platformIssuerID, &Options{CheckRevocations: true, Getter: testcases.TestGetter})
	if err != nil {
		t.Fatal(err)
	}
	collateral, err := raw.parse()
	if err != nil {
		t.Fatal(err)
	}
	return collateral
}

func TestGetPckCrl(t *testing.T) {
	getter := testcases.TestGetter
	ca := platformIssuerID
	collateral := &RawCollateral{}
	if err := getPckCrl(context.Background(), ca, getter, collateral); err != nil {
		t.Error(err)
	}
}

func TestGetTcbInfo(t *testing.T) {
	getter := testcases.TestGetter
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &RawCollateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral, 0); err != nil {
		t.Error(err)
	}
}

func TestVerifyTcbInfoEvaluationDataNumber(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")
	for n, wantErr := range map[int]bool{0: false, 15: false, 16: true} {
		options := &Options{collateral: collateral, Now: testTimeSet(currentTime), EvaluationDataNumber: n}
		err := verifyTCBinfo(options)
		if wantErr != (err != nil) || (wantErr && !strings.Contains(err.Error(), "TCB info has an outdated")) {
			t.Errorf("verifyTCBinfo() with EvaluationDataNumber %d = %v, want error: %v", n, err, wantErr)
		}
	}
}

func TestGetQeIdentity(t *testing.T) {
	getter := testcases.TestGetter
	collateral := &RawCollateral{}
	if err := getQeIdentity(context.Background(), getter, collateral, 0); err != nil {
		t.Error(err)
	}
}

func TestGetQeIdentityWithTcbEvaluationDataNumber(t *testing.T) {
	// Only serve the QE identity at the requested evaluation data number.
	getter := &testcases.Getter{Responses: map[string]testcases.HTTPResponse{
		pcs.QeIdentityURLWithEvaluationDataNumber(15): {
			Header: testcases.QeIdentityHeader,
			Body:   testdata.QeIdentityBody,
		},
	}}
	collateral := &RawCollateral{}
	if err := getQeIdentity(context.Background(), getter, collateral, 15); err != nil {
		t.Error(err)
	}
}

func TestVerifyQeIdentityEvaluationDataNumber(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")
	for n, wantErr := range map[int]bool{0: false, 15: false, 16: true} {
		options := &Options{collateral: collateral, Now: testTimeSet(currentTime), EvaluationDataNumber: n}
		err := verifyQeIdentity(options)
		if wantErr != (err != nil) || (wantErr && !strings.Contains(err.Error(), "QE identity has an outdated")) {
			t.Errorf("verifyQeIdentity() with EvaluationDataNumber %d = %v, want error: %v", n, err, wantErr)
		}
	}
}

func TestGetRootCRL(t *testing.T) {
	getter := testcases.TestGetter
	collateral := &RawCollateral{}
	if err := getQeIdentity(context.Background(), getter, collateral, 0); err != nil {
		t.Fatal(err)
	}

	if err := getRootCrl(context.Background(), getter, collateral); err != nil {
		t.Error(err)
	}
}

func TestExtractFmspcAndCaFromPckCert(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := extractCaFromPckCert(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if ca != platformIssuerID {
		t.Errorf("ca extracted from PCK certificate (%q), does not match with expected ca (%q)", ca, platformIssuerID)
	}
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	exts, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if exts.FMSPC != fmspc {
		t.Errorf("fmspc extracted from PCK cert(%v), does not match with expected fmspc(%v)", exts.FMSPC, fmspc)
	}
}

func TestObtainAndVerifyCollateral(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)
	options := &Options{GetCollateral: true, CheckRevocations: true, Getter: getter, Now: testTimeSet(currentTime)}
	collateral := fetchTestCollateral(t, fmspc)
	options.collateral = collateral
	if err := verifyCollateral(options); err != nil {
		t.Error(err)
	}
}

func TestNegativeObtainAndVerifyCollateral(t *testing.T) {
	getter := testcases.TestGetter
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	options := &Options{GetCollateral: true, CheckRevocations: true, Getter: getter, Now: testTimeSet(futureTime)}
	collateral := fetchTestCollateral(t, fmspc)
	options.collateral = collateral
	wantErr := "tcbInfo has expired"
	if err := verifyCollateral(options); err == nil || err.Error() != wantErr {
		t.Errorf("Collaterals Expired: verifyCollateral() = %v. Want error %v", err, wantErr)
	}
}

func TestVerifyUsingTcbInfoV4(t *testing.T) {
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := fetchTestCollateral(t, fmspc)
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	// For the purpose of testing, converting all SVNs value to 0
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	testCases := []struct {
		name         string
		fmspcMutator func(string) string
	}{
		{
			name:         "as is",
			fmspcMutator: func(s string) string { return s },
		},
		{
			name:         "uppercase",
			fmspcMutator: strings.ToUpper,
		},
		{
			name:         "lowercase",
			fmspcMutator: strings.ToLower,
		},
	}
	originalFmspc := tcbInfo.Fmspc
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tcbInfo.Fmspc = tc.fmspcMutator(originalFmspc)
			if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: tcbInfo, pckCertExtensions: ext}); err != nil {
				t.Errorf("verifyTdQuoteBody() failed with %s FMSPC value: %v", tc.name, err)
			}
		})
	}
}

func TestVerifyUsingTcbInfoV5(t *testing.T) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	fmspc := ext.FMSPC
	collateral := fetchTestCollateral(t, fmspc)
	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("quote is not a QuoteV5")
	}
	tdQuoteBody := quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5()

	testCases := []struct {
		name         string
		fmspcMutator func(string) string
	}{
		{
			name:         "as is",
			fmspcMutator: func(s string) string { return s },
		},
		{
			name:         "uppercase",
			fmspcMutator: strings.ToUpper,
		},
		{
			name:         "lowercase",
			fmspcMutator: strings.ToLower,
		},
	}
	originalFmspc := tcbInfo.Fmspc
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tcbInfo.Fmspc = tc.fmspcMutator(originalFmspc)
			if err := verifyTdQuoteBody(tdQuoteBody, &tdQuoteBodyOptions{tcbInfo: tcbInfo, pckCertExtensions: ext}); err != nil {
				t.Errorf("verifyTdQuoteBody() failed with %s FMSPC value: %v", tc.name, err)
			}
		})
	}
}

func TestNegativeVerifyUsingTcbInfoV4(t *testing.T) {
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := fetchTestCollateral(t, fmspc)
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	var sampleTcbInfo pcs.TdxTcbInfo

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.Fmspc = "11111f000000"
	wantErr := `FMSPC from PCK Certificate("50806f000000") is not equal to FMSPC value from Intel PCS's reported TDX TCB info("11111f000000")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("FMSPC value changed: VerifyTdQuoteBody() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.PceID = "1111"
	wantErr = `PCEID from PCK Certificate("0000") is not equal to PCEID from Intel PCS's reported TDX TCB info("1111")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("PCEID value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.TdxModule.Mrsigner.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `MRSIGNERSEAM value from TD Quote Body("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000") is not equal to TdxModule.Mrsigner field in Intel PCS's reported TDX TCB info("0102030405060708090a")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("Mrsigner value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.TdxModule.Attributes.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `AttributesMask value("0000000000000000") is not equal to TdxModule.Attributes field in Intel PCS's reported TDX TCB info("0102030405060708090a")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("Attributes value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}
}

func TestVerifyUsingQeIdentityV4(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("Quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &qeIdentity}); err != nil {
		t.Error(err)
	}
}

func TestVerifyUsingQeIdentityV5(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")

	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("quote is not a QuoteV5")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	// There is no specific URL for getting QE Identity response from testdata in order to create a separate response for v5,
	// hence to utilise existing response for testing, we are updating the ISVSVN value in the response to match the ISVSVN value in the quote.
	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 1
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &qeIdentity}); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerifyUsingQeIdentityV4(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	var sampleQeIdentity pcs.QeIdentity

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Miscselect.Bytes = []byte{1, 2, 3, 4}
	wantErr := "MISCSELECT value(67305985) from Intel PCS's reported QE Identity is not equal to MISCSELECTMask value(0)"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Miscselect value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Attributes.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = "AttributesMask value([17 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0]) is not equal to Attributes value({[1 2 3 4 5 6 7 8 9 10]}) in Intel PCS's reported QE Identity"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Attributes value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Mrsigner.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `MRSIGNER value("dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5") in QE Report is not equal to MRSIGNER value({"\x01\x02\x03\x04\x05\x06\a\b\t\n"}) in Intel PCS's reported QE Identity`
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Mrsigner value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.IsvProdID = 5
	wantErr = "ISV PRODID value(2) in QE Report is not equal to ISV PRODID value(5) in Intel PCS's reported QE Identity"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("IsvProdID value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}
}

func TestNegativeTcbInfoTcbStatusV4(t *testing.T) {
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := fetchTestCollateral(t, fmspc)
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	setTcbSvnValues(10, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	wantErr := "no matching TCB level found"
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("SgxTcbComponents values greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	setTcbSvnValues(0, 10, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("TdxTcbComponents values greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 20
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("PCESvn value greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 0
	tcbInfo.TcbLevels[0].TcbStatus = "OutOfDate"
	if gotErr, wantErr := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext), ErrTdxTcbStatus; gotErr == nil || !errors.Is(gotErr, wantErr) {
		t.Errorf("TCB status expired: checkTcbInfoTcbStatus() = %v. Want error %v", gotErr, wantErr)
	}
}

func TestNegativeCheckQeStatusV4(t *testing.T) {
	collateral := fetchTestCollateral(t, "50806f000000")
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 10
	wantErr := "no matching QE TCB level found"
	if err := checkQeTcbStatus(qeIdentity.TcbLevels, qeReport.GetIsvSvn()); err == nil || err.Error() != wantErr {
		t.Errorf("No matching TCB level: checkQeTcbStatus() = %v. Want error %v", err, wantErr)
	}

	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 0
	qeIdentity.TcbLevels[0].TcbStatus = "OutOfDate"
	if gotErr, wantErr := checkQeTcbStatus(qeIdentity.TcbLevels, qeReport.GetIsvSvn()), ErrEnclaveTcbStatus; gotErr == nil || !errors.Is(gotErr, wantErr) {
		t.Errorf("TCB status expired: checkQeTcbStatus() = %v. Want error %v", gotErr, wantErr)
	}
}

func TestValidateCRL(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	collateral := fetchTestCollateral(t, "50806f000000")

	if err := validateCRL(collateral.RootCaCrl, chain.RootCertificate); err != nil {
		t.Error(err)
	}

	if err := validateCRL(collateral.PckCrl, chain.IntermediateCertificate); err != nil {
		t.Error(err)
	}
}

func TestNegativeRawQuoteVerifyWithCollateral(t *testing.T) {
	getter := testcases.TestGetter
	options := &Options{CheckRevocations: true, GetCollateral: true, Getter: getter, Now: testTimeSet(currentTime), DisableTcbStatusCheck: false}
	wantErr := "TDX TCB info reported by Intel PCS failed TCB status check: no matching TCB level found"
	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err == nil || err.Error() != wantErr {
				t.Errorf("No matching TCB: %s() = %v. Want error %v", name, err, wantErr)
			}
		})
	}
}

func TestNegativeCheckRevocation(t *testing.T) {
	getter := testcases.TestGetter
	options := &Options{CheckRevocations: true, GetCollateral: false, Getter: getter}
	wantErr := "unable to check for certificate revocation as neither GetCollateral nor Collateral is set in the options"
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err == nil || err.Error() != wantErr {
				t.Errorf("Check Revocation Without GetCollateral: %s() = %v. Want error %v", name, err, wantErr)
			}
		})
	}
}

func TestSupportedTcbLevelsFromCollateral(t *testing.T) {
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := fetchTestCollateral(t, fmspc)
	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	// For the purpose of testing, converting all SVNs value to 0
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)

	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}

	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name     string
		options  *Options
		wantPass bool
	}{
		{
			name: "success",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        collateral,
				pckCertExtensions: ext,
			},
			wantPass: true,
		},
		{
			name:     "failed with nil options",
			options:  nil,
			wantPass: false,
		},
		{
			name: "failed with wrong collateral",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        &Collateral{},
				pckCertExtensions: ext,
			},
			wantPass: false,
		},
		{
			name: "failed with nil pckCertExtensions",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        &Collateral{},
				pckCertExtensions: nil,
			},
			wantPass: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tdx, qe, err := SupportedTcbLevelsFromCollateral(quote, tc.options)
			if gotPass := err == nil; gotPass != tc.wantPass {
				t.Errorf("SupportedTcbLevelsFromCollateral() failed, got pass %v, but want %v", gotPass, tc.wantPass)
			}
			if tc.wantPass {
				if got, want := tdx.TcbStatus, pcs.TcbComponentStatusUpToDate; got != want {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected TDX TCB status, got: %v, but want: %v", got, want)
				}
				if _, err := time.Parse(time.RFC3339, tdx.TcbDate); err != nil {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected TDX TCB Date format, got: %v, but want RFC3339 format", tdx.TcbDate)
				}
				if got, want := qe.TcbStatus, pcs.TcbComponentStatusUpToDate; got != want {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected QE TCB status, got: %v, but want: %v", got, want)
				}
				if _, err := time.Parse(time.RFC3339, qe.TcbDate); err != nil {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected QE TCB Date format, got: %v, but want RFC3339 format", qe.TcbDate)
				}
			}
		})
	}

	t.Run("regression test no TCB level", func(t *testing.T) {
		collateral := fetchTestCollateral(t, fmspc)
		collateral.QeIdentity.EnclaveIdentity.TcbLevels = nil
		_, _, err = SupportedTcbLevelsFromCollateral(quote, &Options{
			GetCollateral:     true,
			Now:               testTimeSet(currentTime),
			chain:             chain,
			collateral:        collateral,
			pckCertExtensions: ext,
		})
		if err == nil {
			t.Fatal("SupportedTcbLevelsFromCollateral() didn't return an error when TcbLevels were missing")
		}
	})
}

func TestDetermineRelaunchAdvised(t *testing.T) {
	tcbInfo := pcs.TcbInfo{
		TcbLevels: []pcs.TcbLevel{
			{
				Tcb: pcs.Tcb{
					TdxTcbcomponents: []pcs.TcbComponent{
						{Svn: 1},
						{Svn: 2},
						{Svn: 3},
					},
				},
			},
		},
		TdxModuleIdentities: []pcs.TdxModuleIdentity{
			{
				ID: "TDX_01",
				TcbLevels: []pcs.TcbLevel{
					{
						Tcb: pcs.Tcb{Isvsvn: 5},
					},
				},
			},
		},
	}

	tests := []struct {
		name                  string
		teeTcbSvn2            []byte
		matchedTCbLevelStatus pcs.TcbComponentStatus
		tdxModuleTcbStatus    pcs.TcbComponentStatus
		tcbInfo               pcs.TcbInfo
		wantErr               string
	}{
		{
			name:                  "Nil teeTcbSvn2",
			teeTcbSvn2:            nil,
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "TcbComponentStatus UpToDate",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusUpToDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch advised without config",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvised.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch with config changes",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusConfigurationNeeded,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch with config from tdxModule",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDateConfigurationNeeded,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 no relaunch conditions should succeed",
			teeTcbSvn2:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "teeTcbSvn2[1]!=0 relaunch advised",
			teeTcbSvn2:            []byte{5, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_01
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvised.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]!=0 relaunch with config changes advised",
			teeTcbSvn2:            []byte{5, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_01
			matchedTCbLevelStatus: pcs.TcbComponentStatusConfigurationNeeded,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]!=0 module id mismatch ",
			teeTcbSvn2:            []byte{5, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_02
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "could not find a TDX Module Identity (\"TDX_02\") matching the given TEE TDX version (\"\\x02\")",
		},
		{
			name:                  "teeTcbSvn2[1]!=0 no relaunch conditions met",
			teeTcbSvn2:            []byte{5, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // teeTcbSvn2[2] (2) < latestTcbLevel.Tcb.TdxTcbcomponents[2].Svn (3)
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := determineRelaunchAdvised(tc.teeTcbSvn2, tc.matchedTCbLevelStatus, tc.tdxModuleTcbStatus, tc.tcbInfo)
			if err == nil {
				if tc.wantErr != "" {
					t.Errorf("determineRelaunchAdvised() = nil, want %v", tc.wantErr)
				}
			} else {
				if err.Error() != tc.wantErr {
					t.Errorf("determineRelaunchAdvised() = %v, want %v", err, tc.wantErr)
				}
			}
		})
	}
}

var rawTdxQuoteFuncs = map[string]func([]byte, *Options) error{
	"RawTdxQuote": RawTdxQuote,
	"RawTdxQuoteContext": func(quote []byte, options *Options) error {
		return RawTdxQuoteContext(context.Background(), quote, options)
	},
}

func TestDisableTcbStatusCheckOption(t *testing.T) {
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := fetchTestCollateral(t, fmspc)
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := &collateral.TdxTcbInfo.TcbInfo
	qeIdentity := &collateral.QeIdentity.EnclaveIdentity

	// Align SVNs and fields so that both TCB Info and QE Identity matching succeeds
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 0
	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 0

	// Set MrSigner and SeamAttributes in collateral to match the quote
	tcbInfo.TdxModule.Mrsigner.Bytes = quote.GetTdQuoteBody().GetMrSignerSeam()
	seamAttributes := quote.GetTdQuoteBody().GetSeamAttributes()
	tcbInfo.TdxModule.AttributesMask.Bytes = make([]byte, len(seamAttributes))
	tcbInfo.TdxModule.Attributes.Bytes = make([]byte, len(seamAttributes))
	for i := range seamAttributes {
		tcbInfo.TdxModule.AttributesMask.Bytes[i] = 0xff
		tcbInfo.TdxModule.Attributes.Bytes[i] = seamAttributes[i]
	}

	tcbInfo.TcbLevels[0].TcbStatus = "OutOfDate"

	optsFalse := Options{
		GetCollateral:         true,
		Now:                   defaultTimeSet(),
		chain:                 chain,
		collateral:            collateral,
		pckCertExtensions:     ext,
		DisableTcbStatusCheck: true,
	}
	if err := verifyQuote(quote, &optsFalse); err != nil {
		t.Errorf("verifyQuote() with DisableTcbStatusCheck=true got error %v, want nil", err)
	}

	optsTrue := Options{
		GetCollateral:         true,
		Now:                   defaultTimeSet(),
		chain:                 chain,
		collateral:            collateral,
		pckCertExtensions:     ext,
		DisableTcbStatusCheck: false,
	}
	if err := verifyQuote(quote, &optsTrue); err == nil || !strings.Contains(err.Error(), ErrTdxTcbStatus.Error()) {
		t.Errorf("verifyQuote() with DisableTcbStatusCheck=false got %v, want error containing %v", err, ErrTdxTcbStatus)
	}
}

// rawTestCollateral returns a copy of the sample collateral.
func rawTestCollateral(t *testing.T) *RawCollateral {
	t.Helper()
	r, err := obtainCollateral(context.Background(), "50806f000000", platformIssuerID, &Options{CheckRevocations: true, Getter: testcases.TestGetter})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []*[]byte{&r.TcbInfo, &r.TcbInfoIssuerChain, &r.QeIdentity, &r.QeIdentityIssuerChain, &r.PckCrl, &r.PckCrlIssuerChain, &r.RootCaCrl} {
		*b = bytes.Clone(*b)
	}
	return r
}

// addUnsignedKey adds a key next to the signed value of a PCS response body.
func addUnsignedKey(body []byte, key, value string) []byte {
	body = bytes.TrimSpace(body)
	return append(body[:len(body)-1], fmt.Sprintf(",%q:%s}", key, value)...)
}

func TestRawQuoteVerifyWithProvidedCollateral(t *testing.T) {
	testCases := map[string]struct {
		mutate  func(*RawCollateral)
		opts    func(*Options)
		wantErr string
	}{
		"success": {
			opts: func(o *Options) { o.DisableTcbStatusCheck = true },
		},
		"success with evaluation data number": {
			opts: func(o *Options) { o.DisableTcbStatusCheck = true; o.EvaluationDataNumber = 15 },
		},
		"GetCollateral is ignored": {
			opts: func(o *Options) { o.DisableTcbStatusCheck = true; o.GetCollateral = true },
		},
		// Unmarshaling the whole response into a struct would let these unsigned keys override the TCB
		// levels of the signed values, which would then fail verification.
		"unsigned TCB info next to the signed one is ignored": {
			mutate: func(c *RawCollateral) {
				c.TcbInfo = addUnsignedKey(c.TcbInfo, "TCBInfo", `{"tcbLevels":[]}`)
			},
			opts: func(o *Options) { o.DisableTcbStatusCheck = true },
		},
		"unsigned QE identity next to the signed one is ignored": {
			mutate: func(c *RawCollateral) {
				c.QeIdentity = addUnsignedKey(c.QeIdentity, "EnclaveIdentity", `{"tcbLevels":[]}`)
			},
			opts: func(o *Options) { o.DisableTcbStatusCheck = true },
		},
		// The sample TCB info does not match the sample quote, so this is the first check that fails.
		"TCB status check": {
			wantErr: "TDX TCB info reported by Intel PCS failed TCB status check: no matching TCB level found",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			collateral := rawTestCollateral(t)
			if tc.mutate != nil {
				tc.mutate(collateral)
			}
			options := &Options{
				CheckRevocations: true,
				Collateral:       collateral,
				Getter:           &testcases.Getter{}, // Fails every request.
				Now:              testTimeSet(currentTime),
			}
			if tc.opts != nil {
				tc.opts(options)
			}
			err := RawTdxQuote(testdata.RawQuote, options)
			if tc.wantErr == "" && err != nil {
				t.Errorf("RawTdxQuote() = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
				t.Errorf("RawTdxQuote() = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRawQuoteVerifyWithProvidedCollateralNegative(t *testing.T) {
	testCases := map[string]struct {
		mutate  func(*RawCollateral)
		opts    func(*Options)
		wantErr string
	}{
		"expired TCB info": {
			opts:    func(o *Options) { o.Now.TcbInfo = futureTime },
			wantErr: ErrTcbInfoExpired.Error(),
		},
		"expired QE identity": {
			opts:    func(o *Options) { o.Now.QeIdentity = futureTime },
			wantErr: ErrQeIdentityExpired.Error(),
		},
		"expired PCK CRL": {
			opts:    func(o *Options) { o.Now.PckCrl = futureTime },
			wantErr: ErrPCKCrlExpired.Error(),
		},
		"expired root CA CRL": {
			opts:    func(o *Options) { o.Now.RootCaCrl = futureTime },
			wantErr: ErrRootCaCrlExpired.Error(),
		},
		"outdated evaluation data number": {
			opts:    func(o *Options) { o.EvaluationDataNumber = 16 },
			wantErr: "TCB info has an outdated TcbEvaluationDataNumber",
		},
		"missing TCB info": {
			mutate:  func(c *RawCollateral) { c.TcbInfo = nil },
			wantErr: "could not parse collaterals",
		},
		"missing PCK CRL": {
			mutate:  func(c *RawCollateral) { c.PckCrl = nil },
			wantErr: ErrCrlEmpty.Error(),
		},
		"invalid PCK CRL": {
			mutate:  func(c *RawCollateral) { c.PckCrl = []byte("garbage") },
			wantErr: "could not parse collaterals: PCK CRL",
		},
		"invalid issuer chain": {
			mutate:  func(c *RawCollateral) { c.TcbInfoIssuerChain = []byte("garbage") },
			wantErr: "could not parse collaterals",
		},
		"tampered TCB info": {
			mutate: func(c *RawCollateral) {
				c.TcbInfo = bytes.Replace(c.TcbInfo, []byte(`"tcbInfo":{`), []byte(`"tcbInfo":{ `), 1)
			},
			wantErr: "tcbInfo response verification failed",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			collateral := rawTestCollateral(t)
			if tc.mutate != nil {
				tc.mutate(collateral)
			}
			options := &Options{
				CheckRevocations: true,
				Collateral:       collateral,
				Getter:           &testcases.Getter{},
				Now:              testTimeSet(currentTime),
			}
			if tc.opts != nil {
				tc.opts(options)
			}
			err := RawTdxQuote(testdata.RawQuote, options)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RawTdxQuote() = %v, want error containing %q", err, tc.wantErr)
			}
			// Invalid provided collateral must not be reported as a network problem.
			var crlErr CRLUnavailableErr
			var recreationErr *trust.AttestationRecreationErr
			if errors.As(err, &crlErr) || errors.As(err, &recreationErr) {
				t.Errorf("RawTdxQuote() returned %T, want an error that does not indicate a network problem", err)
			}
		})
	}
}
