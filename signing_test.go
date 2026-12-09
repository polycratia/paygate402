package paygate402

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// The failure modes of the two signed forms this server issues. A quote says
// "these were my terms" and a receipt says "this payment settled here", so what
// is worth pinning down is every way those bytes could be read as something
// else: a value shifted across two fields, a record presented as an offer, an
// offer read a moment after it stopped standing.

func sigKey() []byte { return []byte("a secret this server keeps") }

func sigNow() time.Time { return time.Unix(1800000000, 0) }

func sigTerms() Requirements {
	return Requirements{
		Scheme:            "exact",
		Network:           "base",
		MaxAmountRequired: "10000",
		Resource:          "https://api.example.com/report",
		PayTo:             "0x0000000000000000000000000000000000000001",
		Asset:             "0x0000000000000000000000000000000000000002",
		MaxTimeoutSeconds: 60,
	}
}

func sigQuote() Quote {
	base := sigTerms()
	return Quote{
		Amount:   base.MaxAmountRequired,
		Asset:    base.Asset,
		Network:  base.Network,
		Resource: base.Resource,
		PayTo:    base.PayTo,
		Expiry:   sigNow().Add(time.Minute).UTC(),
		Nonce:    "0123456789abcdef0123456789abcdef",
	}
}

func sigReceipt() Receipt {
	base := sigTerms()
	return Receipt{
		Payment:     "e3b0c44298fc1c149afbf4c8996fb924",
		Payer:       "0xc0ffee",
		Amount:      base.MaxAmountRequired,
		Asset:       base.Asset,
		Network:     base.Network,
		Resource:    base.Resource,
		PayTo:       base.PayTo,
		Transaction: "0xfeed",
		Settled:     sigNow().UTC(),
		Issuer:      "api.example.com",
	}
}

func sigPayment() Payment {
	base := sigTerms()
	return Payment{
		X402Version: Version,
		Scheme:      base.Scheme,
		Network:     base.Network,
		Payload:     json.RawMessage(`{"nonce":"0123456789abcdef"}`),
	}
}

func sigQuoteSigner() *QuoteSigner {
	return &QuoteSigner{Key: sigKey(), TTL: time.Minute, Now: sigNow}
}

func sigReceiptSigner() *ReceiptSigner {
	return &ReceiptSigner{Key: sigKey(), Issuer: "api.example.com", Now: sigNow}
}

func sigSignedQuote(t *testing.T) Quote {
	t.Helper()
	signed, err := sigQuoteSigner().Sign(sigQuote())
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func sigSignedReceipt(t *testing.T) Receipt {
	t.Helper()
	signed, err := sigReceiptSigner().Sign(sigReceipt())
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The reason the canonical form writes lengths rather than separators: two
// offers that a concatenation would run together must not sign the same bytes,
// or the cheaper one's signature would stand for the dearer one.
func TestLengthsInTheSignedFormKeepOneValueFromReadingAsTwoFields(t *testing.T) {
	signer := sigQuoteSigner()

	left := sigQuote()
	left.Amount, left.Asset = "1", "0xaa"
	right := sigQuote()
	right.Amount, right.Asset = "10", "xaa"

	if bytes.Equal(left.Canonical(), right.Canonical()) {
		t.Fatal("two different offers signed the same bytes: a value was read as spanning two fields")
	}

	signed, err := signer.Sign(left)
	if err != nil {
		t.Fatal(err)
	}
	moved := right
	moved.Signature = signed.Signature
	if err := signer.Verify(moved); !errors.Is(err, ErrQuoteSignature) {
		t.Errorf("err = %v, want the signature of a different offer refused", err)
	}
}

// A field left empty is not written at all, which is what lets a field added in
// a later version leave older signed bytes exactly as they were.
func TestAnUnsetFieldIsNotPartOfTheSignedBytes(t *testing.T) {
	bare := sigQuote()
	bare.Network, bare.Resource, bare.PayTo = "", "", ""
	for _, name := range []string{"network", "resource", "payTo"} {
		if bytes.Contains(bare.Canonical(), []byte(name)) {
			t.Errorf("the signed bytes name %q, which this quote does not set", name)
		}
	}
	if !bytes.Contains(sigQuote().Canonical(), []byte("network")) {
		t.Error("a field that is set was left out of the signed bytes")
	}

	record := sigReceipt()
	record.Transaction, record.Issuer, record.Payer = "", "", ""
	for _, name := range []string{"transaction", "issuer", "payer"} {
		if bytes.Contains(record.Canonical(), []byte(name)) {
			t.Errorf("the signed bytes name %q, which this receipt does not set", name)
		}
	}
}

func TestTheSignatureItselfIsNotPartOfWhatItCovers(t *testing.T) {
	signer := sigQuoteSigner()

	presented := sigQuote()
	presented.Signature = "deadbeef"
	again, err := signer.Sign(presented)
	if err != nil {
		t.Fatal(err)
	}
	if again.Signature != sigSignedQuote(t).Signature {
		t.Error("a signature already on the quote changed the bytes the next one covers")
	}
	if err := signer.Verify(again); err != nil {
		t.Errorf("a re-signed offer does not verify: %v", err)
	}
	if bytes.Contains(again.Canonical(), []byte(again.Signature)) {
		t.Error("the signature is inside the bytes it signs")
	}
}

// One key signs both forms, so each needs its own domain tag: a record must not
// be presentable as an offer, nor an offer as a record.
func TestARecordAndAnOfferAreNotReadableAsEachOtherUnderOneKey(t *testing.T) {
	offer := sigSignedQuote(t)
	record := sigSignedReceipt(t)

	if offer.Signature == record.Signature {
		t.Fatal("one key signed a quote and a receipt into the same signature")
	}

	asOffer := sigQuote()
	asOffer.Signature = record.Signature
	if err := sigQuoteSigner().Verify(asOffer); !errors.Is(err, ErrQuoteSignature) {
		t.Errorf("err = %v, want a receipt refused as an offer", err)
	}

	asRecord := sigReceipt()
	asRecord.Signature = offer.Signature
	if err := sigReceiptSigner().Verify(asRecord); !errors.Is(err, ErrReceiptSignature) {
		t.Errorf("err = %v, want an offer refused as a record", err)
	}
}

// The expiry is signed as whole seconds, so that is the precision it is read
// back at: an offer stands for the whole second before the one it expires on.
func TestAnOfferStandsForTheWholeSecondItExpiresOn(t *testing.T) {
	clock := sigNow()
	signer := &QuoteSigner{Key: sigKey(), TTL: time.Minute, Now: func() time.Time { return clock }}

	offer, err := signer.Issue(sigTerms())
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(1800000060, 0).UTC(); !offer.Expiry.Equal(want) {
		t.Fatalf("expiry = %s, want %s", offer.Expiry, want)
	}

	clock = time.Unix(1800000059, 999999999)
	if err := signer.Verify(offer); err != nil {
		t.Errorf("an offer with a second left on it was refused: %v", err)
	}
	if offer.Expired(clock) {
		t.Error("sub-second precision ended the offer early; it is not part of what was signed")
	}

	clock = time.Unix(1800000060, 0)
	if err := signer.Verify(offer); !errors.Is(err, ErrQuoteExpired) {
		t.Errorf("err = %v, want the offer refused on the second it expires", err)
	}
}

// The signature is checked before the expiry: an offer nobody here signed is
// refused as forged rather than as late, whatever the clock says.
func TestAForgedOfferIsRefusedAsForgedRatherThanAsLate(t *testing.T) {
	clock := sigNow()
	signer := &QuoteSigner{Key: sigKey(), TTL: time.Minute, Now: func() time.Time { return clock }}

	offer, err := signer.Sign(sigQuote())
	if err != nil {
		t.Fatal(err)
	}
	cheaper := offer
	cheaper.Amount = "1"

	if err := signer.Verify(cheaper); !errors.Is(err, ErrQuoteSignature) {
		t.Errorf("err = %v, want an edited offer refused as forged", err)
	}
	clock = time.Unix(1800001000, 0)
	if err := signer.Verify(cheaper); !errors.Is(err, ErrQuoteSignature) {
		t.Errorf("err = %v, want it still refused as forged once it would also have expired", err)
	}
	if err := signer.Verify(offer); !errors.Is(err, ErrQuoteExpired) {
		t.Errorf("err = %v, want an untouched offer refused as late", err)
	}
}

func TestAnOfferOrRecordWithNoUsableSignatureIsRefused(t *testing.T) {
	offer := sigSignedQuote(t)
	record := sigSignedReceipt(t)

	for name, signature := range map[string]string{
		"no signature at all":          "",
		"a signature that is not hex":  "not-hex",
		"half of a signature":          offer.Signature[:16],
	} {
		t.Run(name, func(t *testing.T) {
			presented := offer
			presented.Signature = signature
			if err := sigQuoteSigner().Verify(presented); !errors.Is(err, ErrQuoteSignature) {
				t.Errorf("offer with %s: err = %v, want it refused", name, err)
			}
			kept := record
			if signature == offer.Signature[:16] {
				kept.Signature = record.Signature[:16]
			} else {
				kept.Signature = signature
			}
			if err := sigReceiptSigner().Verify(kept); !errors.Is(err, ErrReceiptSignature) {
				t.Errorf("record with %s: err = %v, want it refused", name, err)
			}
		})
	}
}

// An amount is whole units of its own asset. Anything else is refused rather
// than parsed into something close to it.
func TestAnAmountMustBeWholeUnitsOfItsAsset(t *testing.T) {
	for _, amount := range []string{"1.0", "+1", "-1", " 1", "1e3", "0x10", "ten"} {
		offer := sigQuote()
		offer.Amount = amount
		err := offer.Validate()
		if err == nil {
			t.Errorf("an offer priced %q was accepted", amount)
			continue
		}
		if !errors.Is(err, ErrQuoteIncomplete) || !strings.Contains(err.Error(), "amount") {
			t.Errorf("amount %q: err = %v, want an incomplete quote naming the amount", amount, err)
		}
		if _, err := sigQuoteSigner().Sign(offer); err == nil {
			t.Errorf("an offer priced %q was signed anyway", amount)
		}

		record := sigReceipt()
		record.Amount = amount
		if err := record.Validate(); !errors.Is(err, ErrReceiptIncomplete) {
			t.Errorf("a record of %q: err = %v, want an incomplete receipt", amount, err)
		}
	}

	for _, amount := range []string{"0", "007", "10000"} {
		offer := sigQuote()
		offer.Amount = amount
		if err := offer.Validate(); err != nil {
			t.Errorf("an offer priced %q was refused: %v", amount, err)
		}
	}
}

func TestAnIncompleteOfferOrRecordNamesEveryFieldItIsMissing(t *testing.T) {
	err := Quote{}.Validate()
	if err == nil {
		t.Fatal("an empty quote was accepted")
	}
	if !errors.Is(err, ErrQuoteIncomplete) {
		t.Errorf("err = %v, want ErrQuoteIncomplete", err)
	}
	if !strings.Contains(err.Error(), "amount, asset, expiry, nonce") {
		t.Errorf("missing fields are not named in a fixed order: %v", err)
	}

	err = Receipt{}.Validate()
	if err == nil {
		t.Fatal("an empty receipt was accepted")
	}
	if !errors.Is(err, ErrReceiptIncomplete) {
		t.Errorf("err = %v, want ErrReceiptIncomplete", err)
	}
	if !strings.Contains(err.Error(), "amount, asset, payment, settled") {
		t.Errorf("missing fields are not named in a fixed order: %v", err)
	}
}

// The headers both forms travel in, and the ways they arrive unreadable.
func TestAnOfferOrRecordThatCannotBeReadSaysWhy(t *testing.T) {
	offer, err := EncodeQuote(sigSignedQuote(t))
	if err != nil {
		t.Fatal(err)
	}
	record, err := EncodeReceipt(sigSignedReceipt(t))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := DecodeQuote(""); !errors.Is(err, ErrNoQuote) {
		t.Errorf("err = %v, want ErrNoQuote", err)
	}
	if _, err := DecodeQuote("   "); !errors.Is(err, ErrNoQuote) {
		t.Errorf("a header of nothing but space: err = %v, want ErrNoQuote", err)
	}
	if _, err := DecodeQuote("!!!!"); !errors.Is(err, ErrQuoteMalformed) {
		t.Errorf("err = %v, want ErrQuoteMalformed", err)
	}
	notJSON := base64.StdEncoding.EncodeToString([]byte("not an offer"))
	if _, err := DecodeQuote(notJSON); !errors.Is(err, ErrQuoteMalformed) {
		t.Errorf("base64 of something that is not JSON: err = %v, want ErrQuoteMalformed", err)
	}
	if _, err := DecodeQuote(strings.TrimRight(offer, "=")); err != nil {
		t.Errorf("unpadded base64 was refused: %v", err)
	}
	back, err := DecodeQuote("  " + offer + "\n")
	if err != nil {
		t.Fatalf("a header with surrounding space was refused: %v", err)
	}
	if err := sigQuoteSigner().Verify(back); err != nil {
		t.Errorf("an offer did not survive its own header: %v", err)
	}

	if _, err := DecodeReceipt(""); !errors.Is(err, ErrNoReceipt) {
		t.Errorf("err = %v, want ErrNoReceipt", err)
	}
	if _, err := DecodeReceipt("!!!!"); !errors.Is(err, ErrReceiptMalformed) {
		t.Errorf("err = %v, want ErrReceiptMalformed", err)
	}
	if _, err := DecodeReceipt(notJSON); !errors.Is(err, ErrReceiptMalformed) {
		t.Errorf("base64 of something that is not JSON: err = %v, want ErrReceiptMalformed", err)
	}
	if _, err := DecodeReceipt(strings.TrimRight(record, "=")); err != nil {
		t.Errorf("unpadded base64 was refused: %v", err)
	}
	kept, err := DecodeReceipt(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigReceiptSigner().Verify(kept); err != nil {
		t.Errorf("a record did not survive its own header: %v", err)
	}
}

// A signature says the offer was issued here, not that it was issued for what
// is being bought now. Covers is the second half of that, field by field.
func TestAnOfferForOtherTermsDoesNotCoverTheseOnes(t *testing.T) {
	base := sigTerms()
	if err := sigQuote().Covers(base); err != nil {
		t.Fatalf("the offer behind these terms does not cover them: %v", err)
	}

	// What a human is shown is not part of the price.
	described := base
	described.Description = "One generated report"
	described.MimeType = "application/json"
	if err := sigQuote().Covers(described); err != nil {
		t.Errorf("a changed description cost the offer its terms: %v", err)
	}

	cases := map[string]func(*Quote){
		"amount":   func(q *Quote) { q.Amount = "1" },
		"asset":    func(q *Quote) { q.Asset = "0x00000000000000000000000000000000000000ff" },
		"network":  func(q *Quote) { q.Network = "" },
		"payTo":    func(q *Quote) { q.PayTo = "0x00000000000000000000000000000000000000ee" },
		"resource": func(q *Quote) { q.Resource = "https://api.example.com/cheaper" },
	}
	for field, tamper := range cases {
		t.Run(field, func(t *testing.T) {
			offer := sigQuote()
			tamper(&offer)
			err := offer.Covers(base)
			if !errors.Is(err, ErrQuoteMismatch) {
				t.Fatalf("err = %v, want a mismatch on %s", err, field)
			}
			if !strings.Contains(err.Error(), field) {
				t.Errorf("the refusal does not name %s: %v", field, err)
			}
		})
	}
}

func TestAReceiptRecordsThePaymentItBelongsToAndFallsBackToTheTerms(t *testing.T) {
	clock := time.Unix(1800000000, 987654321)
	signer := &ReceiptSigner{Key: sigKey(), Issuer: "api.example.com", Now: func() time.Time { return clock }}
	paid := sigPayment()

	record, err := signer.Issue(paid, sigTerms(), Settlement{
		Success: true, Transaction: "0xfeed", Payer: "0xc0ffee",
	})
	if err != nil {
		t.Fatal(err)
	}
	if record.Payment != PaymentKey(paid) {
		t.Errorf("payment = %q, want the replay key of the payment that settled", record.Payment)
	}
	if record.Network != sigTerms().Network {
		t.Errorf("network = %q, want the terms' own when the facilitator named none", record.Network)
	}
	if record.Payer != "0xc0ffee" || record.Issuer != "api.example.com" {
		t.Errorf("receipt = %+v, want the payer the facilitator named and this issuer", record)
	}
	if want := time.Unix(1800000000, 0).UTC(); !record.Settled.Equal(want) || record.Settled.Location() != time.UTC {
		t.Errorf("settled = %s, want %s: the instant read out is the instant signed", record.Settled, want)
	}
	if err := signer.Verify(record); err != nil {
		t.Errorf("a receipt this server just issued does not verify here: %v", err)
	}

	named, err := signer.Issue(paid, sigTerms(), Settlement{Success: true, Network: "base-sepolia"})
	if err != nil {
		t.Fatal(err)
	}
	if named.Network != "base-sepolia" {
		t.Errorf("network = %q, want what the facilitator reported", named.Network)
	}

	unpriced := sigTerms()
	unpriced.MaxAmountRequired = ""
	if _, err := signer.Issue(paid, unpriced, Settlement{Success: true}); !errors.Is(err, ErrReceiptIncomplete) {
		t.Errorf("err = %v, want a receipt that would record no amount refused", err)
	}
}

func TestASignerWithoutItsKeyIssuesNothingAndChecksNothing(t *testing.T) {
	offer := sigSignedQuote(t)
	keyless := &QuoteSigner{Now: sigNow}
	if _, err := keyless.Issue(sigTerms()); !errors.Is(err, ErrNoQuoteKey) {
		t.Errorf("err = %v, want ErrNoQuoteKey", err)
	}
	if _, err := keyless.Sign(sigQuote()); !errors.Is(err, ErrNoQuoteKey) {
		t.Errorf("err = %v, want ErrNoQuoteKey", err)
	}
	if err := keyless.Verify(offer); !errors.Is(err, ErrNoQuoteKey) {
		t.Errorf("err = %v, want ErrNoQuoteKey rather than a verdict on the offer", err)
	}

	record := sigSignedReceipt(t)
	keylessRecords := &ReceiptSigner{Now: sigNow}
	if _, err := keylessRecords.Issue(sigPayment(), sigTerms(), Settlement{Success: true}); !errors.Is(err, ErrNoReceiptKey) {
		t.Errorf("err = %v, want ErrNoReceiptKey", err)
	}
	if _, err := keylessRecords.Sign(sigReceipt()); !errors.Is(err, ErrNoReceiptKey) {
		t.Errorf("err = %v, want ErrNoReceiptKey", err)
	}
	if err := keylessRecords.Verify(record); !errors.Is(err, ErrNoReceiptKey) {
		t.Errorf("err = %v, want ErrNoReceiptKey rather than a verdict on the record", err)
	}
}
