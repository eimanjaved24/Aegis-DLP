"""Realistic phishing email test -- run this from ml-models/email-phishing/"""

from predict_email import predict

subject = "Action Required: Payment Confirmation for Order #PK-88213"

body = """Dear Valued Customer,

We hope this email finds you well. Our records indicate that the payment for your recent order (Order #PK-88213) placed on Daraz.pk could not be verified by your bank due to a temporary hold on your card.

To avoid cancellation of your order and to ensure your item ships on schedule, please confirm your payment details within the next 24 hours.

Order Summary:
- Item: Wireless Bluetooth Earbuds
- Amount: Rs. 3,499
- Status: Payment Verification Pending

Please click the secure link below to complete verification:

http://daraz-payments-secure.com/verify?order=PK88213

If you do not complete this step within 24 hours, your order will be automatically cancelled and any held funds will be released back to your account within 5-7 business days.

Thank you for shopping with us.

Warm regards,
Customer Support Team
Daraz.pk Order Services
"""

sender = '"Daraz.pk Order Services" <support@daraz-orders-help.com>'

result = predict(subject=subject, body=body, sender=sender, urls=1)
print("Subject:", subject)
print("Sender:", sender)
print("Result:", result)