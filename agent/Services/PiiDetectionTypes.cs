namespace EndpointDlp.Agent.Services;

// The wire names of every PII detection type the agent can report, in one
// place. The manager keeps the same list in
// manager/server/src/lib/piiDetectionTypes.js (server validation and the
// detection_type CHECK constraints, migration 0034), and the console's
// policy form offers BuiltInDetectors. manager/server/test/
// piiDetectionTypesConsistency.test.js reads this file and fails if the two
// ever drift apart -- add a type here and there together.
//
// Existing names are kept as they were first shipped (card_number,
// national_id, passport_number) so stored rows and saved policies keep
// meaning the same thing.
public static class PiiDetectionTypes
{
    public const string CardNumber = "card_number";
    public const string Iban = "iban";
    public const string BankAccount = "bank_account";
    public const string NationalId = "national_id";
    public const string Phone = "phone";
    public const string Email = "email";
    public const string PassportNumber = "passport_number";
    public const string CustomerId = "customer_id";
    public const string OrderId = "order_id";
    public const string Address = "address";
    public const string DateOfBirth = "date_of_birth";
    public const string CustomRegex = "custom_regex";
    public const string CustomKeyword = "custom_keyword";

    // What a pii_discovery policy's discovery_config.detectors can name.
    public static readonly IReadOnlyList<string> BuiltInDetectors = new[]
    {
        CardNumber, Iban, BankAccount, NationalId, Phone, Email, PassportNumber,
        CustomerId, OrderId, Address, DateOfBirth,
    };

    // Every detection_type a reported finding can carry.
    public static readonly IReadOnlyList<string> All =
        BuiltInDetectors.Concat(new[] { CustomRegex, CustomKeyword }).ToArray();
}
