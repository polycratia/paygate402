package paygate402

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// What a signature is worth in practice is decided at these edges: a header a
// client mangled, a field a holder edited, a second that has just passed. None
// of it needs a gate or a facilitator.

func codecKey() []byte { return []byte("a secret this server keeps") }

// codecMoment is a whole second, which is the precision both canonical forms
// sign a time at.
func codecMoment() time.Time { return time.Unix(1800000000, 0).UTC() }

func signableQuote() Quote {
	return Quote{
		Amount: "10000",
		Asset:  "0x0000000000000000000000000000000000000002",
		Nonce:  "0123456789abcdef0123456789abcdef",
		Expiry: codecMoment().Add(time.Minute),
	}
}

func signableReceipt() Receipt {
	return Receipt{
		Payment: "ca11ab1e",
		Amount:  "10000",
		Asset:   "0x0000000000000000000000000000000000000002",
		Settled: codecMoment(),
	}
}

// Lengths rather than separators. These two offers are different offers, and
// their parts simply concatenated would be the same bytes: "amount1asset00"
// either way round.
func TestTheCanonicalFormCannotBeReadAsTwoFields(t *testing.T) {
	first, second := signableQuote(), signableQuote()
	first.Amount, first.Asset = "1", "00"
	second.Amount, second.Asset = "10", "0"

	if bytes.Equal(first.Canonical(), second.Canonical()) {
		t.Fatal("two different offers signed the same bytes: a value was read as two fields")
	}

	signer := &QuoteSigner{Key: codecKey(), Now: codecMoment}
	one, err := signer.Sign(first)
	if err != nil {
		t.Fatal(err)
	}
	other, err := signer.Sign(second)
	if err != nil {
		t.Fatal(err)
	}
	if one.Signature == other.Signature {
		t.Error("one signature stands for both offers")
	}
}

// An unset optional field is not written at all, which is what lets a later
// version add one without breaking the signatures already issued. The same
// rule is what carries a sparse quote through a header: JSON drops the empty
// fields, and the bytes that come back are the bytes that were signed.
func TestAQuoteWithNoOptionalFieldsSurvivesItsHeader(t *testing.T) {
	signer := &QuoteSigner{Key: codecKey(), Now: codecMoment}
	signed, err := signer.Sign(signableQuote())
	if err != nil {
		t.Fatal(err)
	}
	if signed.Network != "" || signed.PayTo != "" || signed.Resource != "" {
		t.Fatal("the fixture stopped being the sparse quote this test is about")
	}

	header, err := EncodeQuote(signed)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"padded":   header,
		"unpadded": strings.TrimRight(header, "="),
	} {
		back, err := DecodeQuote(value)
		if err != nil {
			t.Fatalf("%s header: %v", name, err)
		}
		if err := signer.Verify(back); err != nil {
			t.Errorf("%s header: the offer this server signed does not verify here: %v", name, err)
		}
	}
}

// "There was nothing" and "there was something unreadable" are different
// answers, and both codecs draw the line in the same place.
func TestAHeaderThatCouldNotBeReadSaysWhichWayItFailed(t *testing.T) {
	cases := map[string]struct {
		header  string
		quote   error
		receipt error
	}{
		"nothing at all":         {"", ErrNoQuote, ErrNoReceipt},
		"only spaces":            {"   ", ErrNoQuote, ErrNoReceipt},
		"not base64":             {"!!!!", ErrQuoteMalformed, ErrReceiptMalformed},
		"base64 of plain text":   {base64.StdEncoding.EncodeToString([]byte("not JSON")), ErrQuoteMalformed, ErrReceiptMalformed},
		"base64 of a JSON array": {base64.StdEncoding.EncodeToString([]byte("[]")), ErrQuoteMalformed, ErrReceiptMalformed},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeQuote(want.header); !errors.Is(err, want.quote) {
				t.Errorf("DecodeQuote error = %v, want %v", err, want.quote)
			}
			if _, err := DecodeReceipt(want.header); !errors.Is(err, want.receipt) {
				t.Errorf("DecodeReceipt error = %v, want %v", err, want.receipt)
			}
		})
	}
}

// A signature that is not a signature is refused as one rather than crashing
// on the way to being compared.
func TestASignatureIsRefusedBeforeItIsEvenHex(t *testing.T) {
	quotes := &QuoteSigner{Key: codecKey(), Now: codecMoment}
	receipts := &ReceiptSigner{Key: codecKey()}

	for name, signature := range map[string]string{
		"no signature at all":                 "",
		"not hex":                             "not-a-signature",
		"half a byte":                         "abc",
		"the right length of the wrong bytes": strings.Repeat("00", 32),
	} {
		t.Run(name, func(t *testing.T) {
			quote := signableQuote()
			quote.Signature = signature
			if err := quotes.Verify(quote); !errors.Is(err, ErrQuoteSignature) {
				t.Errorf("quote error = %v, want %v", err, ErrQuoteSignature)
			}

			receipt := signableReceipt()
			receipt.Signature = signature
			if err := receipts.Verify(receipt); !errors.Is(err, ErrReceiptSignature) {
				t.Errorf("receipt error = %v, want %v", err, ErrReceiptSignature)
			}
		})
	}
}

// A missing key is the operator's mistake in both directions: a signer with
// none must not quietly sign with an empty one, or check against it.
func TestASignerWithoutAKeyNeitherSignsNorVerifies(t *testing.T) {
	quotes := &QuoteSigner{}
	if _, err := quotes.Sign(signableQuote()); !errors.Is(err, ErrNoQuoteKey) {
		t.Errorf("Sign error = %v, want %v", err, ErrNoQuoteKey)
	}
	if err := quotes.Verify(signableQuote()); !errors.Is(err, ErrNoQuoteKey) {
		t.Errorf("Verify error = %v, want %v", err, ErrNoQuoteKey)
	}

	receipts := &ReceiptSigner{}
	if _, err := receipts.Sign(signableReceipt()); !errors.Is(err, ErrNoReceiptKey) {
		t.Errorf("Sign error = %v, want %v", err, ErrNoReceiptKey)
	}
	if err := receipts.Verify(signableReceipt()); !errors.Is(err, ErrNoReceiptKey) {
		t.Errorf("Verify error = %v, want %v", err, ErrNoReceiptKey)
	}
}

// The offer stands until the second it names, and that second it is over. Any
// finer reading of the expiry is not part of the offer: the signature covers
// whole seconds, so a sub-second difference neither extends an offer nor
// breaks a signature.
func TestTheExpiryIsTheSecondTheOfferStops(t *testing.T) {
	clock := codecMoment()
	signer := &QuoteSigner{Key: codecKey(), Now: func() time.Time { return clock }}
	signed, err := signer.Sign(signableQuote())
	if err != nil {
		t.Fatal(err)
	}

	clock = signed.Expiry.Add(-time.Nanosecond)
	if err := signer.Verify(signed); err != nil {
		t.Errorf("an offer read a nanosecond before its expiry was refused: %v", err)
	}
	clock = signed.Expiry
	if err := signer.Verify(signed); !errors.Is(err, ErrQuoteExpired) {
		t.Errorf("error = %v, want %v on the second the offer names", err, ErrQuoteExpired)
	}

	fuzzy := signed
	fuzzy.Expiry = fuzzy.Expiry.Add(999 * time.Millisecond)
	if !bytes.Equal(fuzzy.Canonical(), signed.Canonical()) {
		t.Fatal("sub-second precision reached the signed bytes")
	}
	clock = signed.Expiry.Add(-time.Nanosecond)
	if err := signer.Verify(fuzzy); err != nil {
		t.Errorf("a sub-second difference broke a signature over whole seconds: %v", err)
	}
	clock = signed.Expiry
	if err := signer.Verify(fuzzy); !errors.Is(err, ErrQuoteExpired) {
		t.Errorf("error = %v, want the extra milliseconds to buy no time", err)
	}
}

// A receipt is the other shape: it belongs to one payment, it records one
// second, and it does not run out — there is no clock in Verify to run out
// against.
func TestAReceiptRecordsOneSecondAndOnePayment(t *testing.T) {
	signer := &ReceiptSigner{Key: codecKey()}
	signed, err := signer.Sign(signableReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Verify(signed); err != nil {
		t.Fatalf("a receipt this server issued does not verify here: %v", err)
	}

	moved := signed
	moved.Payment = "a different payment"
	if err := signer.Verify(moved); !errors.Is(err, ErrReceiptSignature) {
		t.Errorf("error = %v, want a receipt moved to another payment refused", err)
	}

	fuzzy := signed
	fuzzy.Settled = fuzzy.Settled.Add(900 * time.Millisecond)
	if err := signer.Verify(fuzzy); err != nil {
		t.Errorf("a sub-second difference broke a signature over whole seconds: %v", err)
	}
	nextSecond := signed
	nextSecond.Settled = nextSecond.Settled.Add(time.Second)
	if err := signer.Verify(nextSecond); !errors.Is(err, ErrReceiptSignature) {
		t.Errorf("error = %v, want a settlement time moved a second refused", err)
	}

	// Edited into something unspendable, the record is refused as incomplete
	// rather than as forged: there is nothing worth checking a signature over.
	edited := signed
	edited.Amount = "ten thousand"
	if err := signer.Verify(edited); !errors.Is(err, ErrReceiptIncomplete) {
		t.Errorf("error = %v, want %v", err, ErrReceiptIncomplete)
	}
}

// One key signs offers and records both, and neither statement can be read as
// the other: the domain tag is the first thing in the signed bytes.
func TestOneKeyCanSignBothWithoutEitherReadingAsTheOther(t *testing.T) {
	key := codecKey()
	quotes := &QuoteSigner{Key: key, Now: codecMoment}
	receipts := &ReceiptSigner{Key: key}

	signedQuote, err := quotes.Sign(signableQuote())
	if err != nil {
		t.Fatal(err)
	}
	signedReceipt, err := receipts.Sign(signableReceipt())
	if err != nil {
		t.Fatal(err)
	}

	asReceipt := signableReceipt()
	asReceipt.Signature = signedQuote.Signature
	if err := receipts.Verify(asReceipt); !errors.Is(err, ErrReceiptSignature) {
		t.Errorf("error = %v, want an offer's signature refused as a record's", err)
	}
	asQuote := signableQuote()
	asQuote.Signature = signedReceipt.Signature
	if err := quotes.Verify(asQuote); !errors.Is(err, ErrQuoteSignature) {
		t.Errorf("error = %v, want a record's signature refused as an offer's", err)
	}

	if bytes.HasPrefix(signableReceipt().Canonical(), appendPart(nil, quoteDomain)) {
		t.Error("a receipt is signed under the quote domain")
	}
	if bytes.HasPrefix(signableQuote().Canonical(), appendPart(nil, receiptDomain)) {
		t.Error("a quote is signed under the receipt domain")
	}
}

// The field an offer leaves out is the field it says nothing about, which is
// not the same as agreeing to whatever is asked for. Otherwise the forward
// compatibility of the canonical form would double as a wildcard.
func TestAFieldLeftOutOfAnOfferIsNotAWildcard(t *testing.T) {
	sparse := signableQuote()
	err := sparse.Covers(Requirements{
		Scheme:            "exact",
		Network:           "base",
		MaxAmountRequired: sparse.Amount,
		Resource:          "https://api.example.com/report",
		PayTo:             "0x0000000000000000000000000000000000000001",
		Asset:             sparse.Asset,
	})
	if !errors.Is(err, ErrQuoteMismatch) {
		t.Fatalf("error = %v, want an offer silent about the network refused for terms that name one", err)
	}
	if !strings.Contains(err.Error(), "network") {
		t.Errorf("the refusal does not name the field that differs: %v", err)
	}
}
