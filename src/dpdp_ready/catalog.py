"""What counts as personal data, and what the DPDP Act says about it.

Section numbers refer to the Digital Personal Data Protection Act, 2023
(No. 22 of 2023). Penalty ceilings come from the Schedule to the Act.
"""

# category -> (label, sensitivity, field-name token patterns)
# sensitivity: "high" = identity/financial/biometric/health: needs strong
# protection; "medium" = direct contact/location; "low" = indirect.
# A pattern is a tuple of tokens that must appear in order in the field name.
CATEGORIES = {
    "aadhaar":   ("Aadhaar number", "high", [("aadhaar",), ("aadhar",), ("uidai",), ("aadhaar", "number")]),
    "pan":       ("PAN", "high", [("pan",), ("pan", "number"), ("pan", "card"), ("pan", "no")]),
    "passport":  ("Passport number", "high", [("passport",)]),
    "voter_id":  ("Voter ID (EPIC)", "high", [("voter", "id"), ("epic", "no"), ("epic", "number")]),
    "driving":   ("Driving licence", "high", [("driving", "licence"), ("driving", "license"), ("dl", "number")]),
    "bank":      ("Bank account", "high", [("account", "number"), ("bank", "account"), ("acc", "no")]),
    "card":      ("Payment card", "high", [("card", "number"), ("cvv",), ("card", "expiry"), ("card", "exp")]),
    "upi":       ("UPI ID", "high", [("upi",), ("vpa",)]),
    "biometric": ("Biometric / face data", "high", [("fingerprint",), ("face", "embedding"), ("face", "id"), ("biometric",), ("selfie",), ("iris",)]),
    "health":    ("Health data", "high", [("blood", "group"), ("medical",), ("diagnosis",), ("prescription",), ("allergies",), ("disability",), ("health",)]),
    "financial": ("Income / credit", "high", [("salary",), ("income",), ("credit", "score"), ("cibil",)]),
    "phone":     ("Phone number", "medium", [("phone",), ("telephone",), ("mobile",), ("whatsapp",), ("contact", "number"), ("msisdn",)]),
    "email":     ("Email address", "medium", [("email",), ("e", "mail")]),
    "name":      ("Name", "medium", [("name",), ("full", "name"), ("first", "name"), ("last", "name")]),
    "dob":       ("Date of birth / age", "medium", [("dob",), ("birth",), ("birthday",), ("age",)]),
    "gender":    ("Gender", "medium", [("gender",), ("sex",)]),
    "address":   ("Postal address", "medium", [("address",), ("street",), ("pincode",), ("pin", "code"), ("zip",), ("postal", "code"), ("landmark",)]),
    "location":  ("Precise location", "medium", [("latitude",), ("longitude",), ("lat",), ("lng",), ("geo",), ("gps",), ("location",)]),
    "device":    ("Device / online IDs", "low", [("ip",), ("ip", "address"), ("device", "id"), ("imei",), ("advertising", "id"), ("gaid",), ("idfa",), ("fcm", "token"), ("push", "token")]),
    "photo":     ("Photo", "low", [("photo",), ("avatar",), ("profile", "pic"), ("profile", "image")]),
    "gstin":     ("GSTIN", "low", [("gstin",), ("gst", "number")]),
}

# Field names that contain a category token but are not personal data.
NOT_PERSONAL = {
    ("name",): {"file", "product", "dish", "restaurant", "company", "brand", "category", "table", "model",
                "column", "event", "plan", "item", "menu", "store", "shop", "tag", "role", "app", "host",
                "domain", "class", "display", "key", "bucket", "service", "city", "state", "country",
                "type", "status", "template", "branch", "bank", "org", "organisation", "organization",
                "business", "merchant", "vendor", "screen", "route", "queue", "job", "path", "field"},
    ("address",): {"ip", "mac", "wallet", "contract", "server", "web", "url", "email"},
    ("age",): {"page", "image", "message", "storage", "usage", "package", "language", "stage", "percentage",
               "average", "mileage", "voltage", "damage", "manage", "coverage", "wage", "dosage", "postage", "passage"},
    ("location",): {"file", "storage", "bucket", "warehouse", "store"},
    ("ip",): set(),
}

SENSITIVE_FOR_ENCRYPTION = {"aadhaar", "pan", "passport", "voter_id", "driving", "bank", "card", "upi",
                            "biometric", "health", "financial"}

# Penalty ceilings from the Schedule to the DPDP Act, 2023.
PENALTY = {
    "security": "up to ₹250 crore (Schedule, item 1: s.8(5) security safeguards)",
    "breach": "up to ₹200 crore (Schedule, item 2: s.8(6) breach notice)",
    "children": "up to ₹200 crore (Schedule, item 3: s.9 children)",
    "other": "up to ₹50 crore (Schedule, item 7: other provisions)",
}

# Known third-party SDKs that receive personal data (Data Processors / other fiduciaries).
THIRD_PARTIES = {
    # analytics / ads / attribution
    "mixpanel": "Mixpanel (analytics)", "mixpanel-browser": "Mixpanel (analytics)",
    "@amplitude/analytics-browser": "Amplitude (analytics)", "amplitude-js": "Amplitude (analytics)",
    "@segment/analytics-next": "Segment (analytics)", "analytics-node": "Segment (analytics)",
    "posthog-js": "PostHog (analytics)", "posthog-node": "PostHog (analytics)", "posthog": "PostHog (analytics)",
    "react-ga": "Google Analytics", "react-ga4": "Google Analytics", "@next/third-parties": "Google Analytics/Tag Manager",
    "firebase": "Firebase (Google)", "@react-native-firebase/analytics": "Firebase Analytics",
    "firebase-admin": "Firebase (Google)",
    "react-facebook-pixel": "Meta Pixel (ads)", "facebook-nodejs-business-sdk": "Meta Conversions API (ads)",
    "hotjar": "Hotjar (session recording)", "@hotjar/browser": "Hotjar (session recording)",
    "clevertap-web-sdk": "CleverTap (engagement)", "clevertap-react-native": "CleverTap (engagement)",
    "moengage": "MoEngage (engagement)", "webengage": "WebEngage (engagement)",
    "react-native-appsflyer": "AppsFlyer (attribution)", "react-native-branch": "Branch (attribution)",
    # errors / infra that see user data
    "@sentry/node": "Sentry (error tracking)", "@sentry/react": "Sentry (error tracking)",
    "@sentry/nextjs": "Sentry (error tracking)", "sentry-sdk": "Sentry (error tracking)",
    # messaging
    "twilio": "Twilio (SMS/WhatsApp)", "msg91": "MSG91 (SMS)", "@sendgrid/mail": "SendGrid (email)",
    "nodemailer": "Email provider via Nodemailer", "@mailchimp/mailchimp_marketing": "Mailchimp (email)",
    "gupshup": "Gupshup (WhatsApp/SMS)", "interakt": "Interakt (WhatsApp)",
    # payments
    "razorpay": "Razorpay (payments)", "stripe": "Stripe (payments)", "cashfree-pg": "Cashfree (payments)",
    "paytmchecksum": "Paytm (payments)", "phonepe-pg-sdk-node": "PhonePe (payments)",
    # AI
    "openai": "OpenAI (AI)", "@anthropic-ai/sdk": "Anthropic (AI)", "anthropic": "Anthropic (AI)",
    "@google/generative-ai": "Google Gemini (AI)", "google-generativeai": "Google Gemini (AI)",
}

ADS_TRACKING = {"Meta Pixel (ads)", "Meta Conversions API (ads)", "Hotjar (session recording)",
                "AppsFlyer (attribution)", "Branch (attribution)", "Google Analytics",
                "Google Analytics/Tag Manager", "Mixpanel (analytics)", "Amplitude (analytics)",
                "Segment (analytics)", "PostHog (analytics)", "Firebase Analytics",
                "CleverTap (engagement)", "MoEngage (engagement)", "WebEngage (engagement)"}

# Project-wide signals: token patterns searched in code/schema identifiers and file paths.
SIGNALS = {
    "consent":   [("consent",), ("opt", "in"), ("optin",), ("withdrawn", "at"), ("consented",)],
    "erasure":   [("delete", "account"), ("delete", "user"), ("delete", "me"), ("erase",), ("erasure",),
                  ("anonymize",), ("anonymise",), ("forget", "me"), ("right", "to", "be", "forgotten")],
    "soft_delete": [("deleted", "at"), ("is", "deleted"), ("soft", "delete"), ("paranoid",)],
    "retention": [("retention",), ("purge",), ("expire", "after", "seconds"), ("ttl",), ("data", "cleanup")],
    "notice":    [("privacy", "policy"), ("privacy", "notice"), ("privacy",)],
    "grievance": [("grievance",), ("dpo",), ("data", "protection", "officer"), ("grievance", "officer")],
    "access":    [("export", "data"), ("download", "data"), ("data", "export"), ("my", "data")],
    "breach":    [("breach",), ("incident", "response"), ("incident",)],
    "children":  [("parent", "consent"), ("parental", "consent"), ("guardian", "consent"), ("guardian", "name"),
                  ("guardian", "phone"), ("is", "minor"), ("is", "child"), ("under", "18"), ("under", "13"),
                  ("age", "gate"), ("age", "verification"), ("verify", "age"), ("child", "account"),
                  ("kids", "mode"), ("coppa",)],
    "encryption": [("encrypt",), ("encrypted",), ("cipher",), ("ciphertext",), ("pgcrypto",), ("kms",), ("hash",), ("hashed",), ("bcrypt",), ("argon",), ("tokenized",), ("masked",)],
}

# Field tokens that mean "settings about X", not X itself (emailQuota, phoneVerified...).
META_TOKENS = {"quota", "limit", "limits", "rate", "count", "settings", "setting", "config", "enabled",
               "verified", "verification", "status", "type", "mode", "url", "template", "provider",
               "transport", "domain", "domains", "reports", "report", "policy", "required", "format",
               "gift", "method", "variant", "discount", "point", "label", "visible", "visibility",
               "preference", "preferences", "notifications", "notification", "language", "locale",
               "version", "length", "regex", "pattern", "field", "fields", "column", "key", "prefix",
               "suffix", "placeholder", "hint", "error", "validation", "is", "has", "show", "allow",
               "send", "sent", "request", "confirm", "changed", "updated", "subject", "body", "enable",
               "by", "confirmation", "save", "draft"}
ID_LINKED = {"email", "name", "phone", "address", "photo"}   # emailId / addressId are foreign keys

# A bare "name" field is personal only on person-like models.
PERSON_MODELS = {"user", "users", "customer", "customers", "account", "profile", "member", "recipient",
                 "contact", "employee", "student", "patient", "person", "people", "partner", "driver",
                 "rider", "lead", "applicant", "guest", "subscriber", "staff", "doctor", "owner", "signer",
                 "invitee", "candidate", "buyer", "seller", "client", "passenger", "learner", "parent",
                 "teacher", "volunteer", "attendee", "participant", "beneficiary", "nominee", "kyc"}
NAME_QUALIFIERS = {"first", "last", "full", "middle", "given", "family", "user", "customer", "billing",
                   "shipping", "contact", "recipient", "sender", "nick", "legal", "father", "mother",
                   "guardian", "spouse", "holder", "account", "beneficiary", "nominee", "patient", "student",
                   "employee", "driver", "owner", "signer"}
PASSWORD_HASHERS = {"bcrypt", "bcryptjs", "argon2", "argon2-cffi", "passlib", "@node-rs/argon2",
                    "@node-rs/bcrypt", "scrypt", "django", "devise", "pwdlib", "bcrypt-ts",
                    "laravel/framework", "spring-security-crypto", "spring-boot-starter-security"}
