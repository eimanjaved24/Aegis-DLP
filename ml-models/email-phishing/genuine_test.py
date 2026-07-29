"""Genuine/legitimate email test -- checks for false positives.
Run this from ml-models/email-phishing/"""

from predict_email import predict

test_cases = [
    {
        "subject": "Your Daraz Order #PK-88213 Has Been Shipped",
        "body": """Hi,

Good news! Your order has been shipped and is on its way.

Order Summary:
- Item: Wireless Bluetooth Earbuds
- Order ID: PK-88213
- Estimated Delivery: 2-4 business days

You can track your shipment anytime from the Orders section in your Daraz app.

Thank you for shopping with us.

Daraz.pk Team
""",
        "sender": '"Daraz.pk" <noreply@daraz.pk>',
        "urls": 0,
    },
    {
        "subject": "Weekly team sync - notes and action items",
        "body": """Hi everyone,

Thanks for joining today's sync. Quick recap of what we covered:

- Sprint review went well, most tickets closed on time
- New feature branch needs code review before Friday
- Next sync is same time next week

Let me know if I missed anything.

Best,
Ali
""",
        "sender": "Ali Raza <ali.raza@company.com>",
        "urls": 0,
    },
    {
        "subject": "Invoice INV-2291 from your web hosting provider",
        "body": """Hello,

This is a reminder that your invoice INV-2291 for the monthly hosting plan is due on the 30th.

You can view and pay this invoice by logging into your account dashboard directly at our website.

If you have already paid, please disregard this message.

Thanks,
Billing Team
""",
        "sender": "billing@realhostingcompany.com",
        "urls": 0,
    },
    {
        "subject": "Your TCS Express parcel is out for delivery",
        "body": """Dear Customer,

Your parcel (Tracking ID: TCS4471829) is out for delivery today.

You do not need to take any action. Our rider will contact you before arrival if needed.

Thank you for choosing TCS Express.
""",
        "sender": '"TCS Express" <alerts@tcsexpress.com>',
        "urls": 0,
    },
]

for case in test_cases:
    result = predict(**case)
    print(f"Subject: {case['subject']}")
    print(f"Sender: {case['sender']}")
    print(f"Result: {result}")
    print("-" * 70)