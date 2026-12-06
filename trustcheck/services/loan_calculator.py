"""Loan cost calculator and "concerning terms" detector.

It never labels a lender as fraudulent – it only highlights terms that are
worth questioning and reminds the user to verify the lender with the RBI.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date

FREQUENCY_LABELS = {"one_time": "One-time", "daily": "Daily", "weekly": "Weekly", "monthly": "Monthly"}
UNIT_DAYS = {"days": 1, "weeks": 7, "months": 30}

PERMISSIONS = {
    "contacts": ("Contacts", "high", "Access to your contacts is not needed to give a loan and has been misused to harass borrowers' friends and family."),
    "gallery": ("Gallery / photos", "high", "Access to your photos is not needed for a loan and can be misused for blackmail."),
    "sms": ("SMS", "high", "Reading your SMS lets an app see bank OTPs and personal messages."),
    "call_logs": ("Call logs", "high", "Your call history is not needed for a loan."),
    "microphone": ("Microphone", "medium", "Microphone access is rarely needed for a loan."),
    "camera": ("Camera", "low", "Camera access may be used for a KYC selfie; it should not be needed afterwards."),
    "location": ("Location", "low", "Location may be used for verification; check why it is needed continuously."),
    "storage": ("Storage / files", "medium", "Access to all files is not needed for a loan."),
}
COLLECTION_TERMS = {
    "contacts_informed": ("Your contacts may be informed / contacted", "high",
                          "Contacting your friends or family about your loan is a harassment tactic; regulated lenders' fair practice codes prohibit it."),
    "penalty_fees": ("High or unclear penalty fees", "medium", "Large late fees can quickly multiply what you owe. Ask for the exact penalty in writing."),
    "auto_debit": ("Auto-debit from your account", "low", "Auto-debit is common, but make sure you know the amount, date and how to cancel the mandate."),
    "none_disclosed": ("Collection terms not disclosed", "medium", "You should know how the lender will collect before you accept a loan."),
}
SUMMARY_LEVELS = ("Several concerning terms", "Some concerning terms", "A few points to check", "No major concerns found")
REMINDERS = (
    "Check whether the lender is a bank/NBFC registered with the RBI, or partners with one, using official RBI sources – not the app's own claims.",
    "Ask for the Key Fact Statement (KFS) showing the APR and all charges before accepting.",
    "Give an app only the permissions it truly needs. You can revoke permissions in your phone settings.",
    "If you face harassment or threats, keep screenshots and report at cybercrime.gov.in or call 1930.",
)


def permission_title(label: str, severity: str) -> str:
    return f"App asks for {label} access" if severity != "low" else f"{label} access"


THREAT_WORDS = re.compile(
    r"\b(contact(s|ed|ing)?\s+(your\s+)?(family|friends|relatives|contacts)|inform\s+(your\s+)?(family|friends|contacts|employer)|"
    r"shame|shaming|defame|viral|morph(ed)?|police\s+case|jail|threat|legal\s+action|social\s+media|whatsapp\s+group|"
    r"photos?\s+(will\s+be\s+)?(shared|sent)|recovery\s+agents?)\b",
    re.I,
)


@dataclass
class LoanInput:
    amount: float
    total_repayment: float
    processing_fee: float = 0.0
    other_charges: float = 0.0
    interest_rate: float | None = None  # % per year, if stated
    frequency: str = "one_time"
    duration_value: int | None = None
    duration_unit: str = "days"
    due_date: date | None = None
    permissions: list[str] = field(default_factory=list)
    collection_terms: list[str] = field(default_factory=list)
    collection_text: str = ""
    advance_fee: bool = False
    today: date | None = None


@dataclass
class Concern:
    severity: str  # high|medium|low
    title: str
    detail: str  # English template; %(name)s values come from ``params``
    params: dict = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.detail % self.params if self.params else self.detail


@dataclass
class LoanResult:
    amount: float
    net_received: float
    total_repayment: float
    total_cost: float
    cost_pct: float
    annualised_pct: float | None
    daily_cost: float | None
    duration_days: int | None
    fees_pct: float
    concerns: list[Concern]
    summary_level: str
    reminders: list[str]

    def to_summary(self) -> dict:
        """Anonymous summary for optional saving (no lender or personal data)."""
        data = asdict(self)
        data["concerns"] = [c["title"] for c in data["concerns"]]
        data.pop("reminders", None)
        return data


def duration_in_days(data: LoanInput) -> int | None:
    if data.duration_value and data.duration_value > 0:
        return data.duration_value * UNIT_DAYS.get(data.duration_unit, 1)
    if data.due_date:
        today = data.today or date.today()
        days = (data.due_date - today).days
        return days if days > 0 else None
    return None


def assess_loan(data: LoanInput, config: dict) -> LoanResult:
    if data.amount <= 0:
        raise ValueError("Loan amount must be greater than zero.")
    fees = max(data.processing_fee, 0) + max(data.other_charges, 0)
    net = data.amount - fees
    if net <= 0:
        raise ValueError("Fees and charges are equal to or larger than the loan amount.")
    if data.total_repayment <= 0:
        raise ValueError("Total repayment must be greater than zero.")

    days = duration_in_days(data)
    cost = data.total_repayment - net
    cost_pct = cost / net * 100
    annual = cost_pct * config["DAYS_PER_YEAR"] / days if days else None
    daily = cost / days if days else None
    fees_pct = fees / data.amount * 100

    concerns: list[Concern] = []
    if days and days <= config["LOAN_SHORT_DURATION_DAYS"] and cost_pct >= config["LOAN_SHORT_DURATION_COST_PCT"]:
        concerns.append(Concern("high", "Very short loan with a high cost",
            "You would pay ₹%(cost)s extra (%(pct)s%% of what you receive) within just %(days)s days.",
            {"cost": f"{cost:,.0f}", "pct": f"{cost_pct:.1f}", "days": days}))
    if fees_pct > config["LOAN_UPFRONT_FEE_PCT"]:
        concerns.append(Concern("high", "Large fees deducted upfront",
            "Fees of ₹%(fees)s are %(pct)s%% of the loan amount, so you receive only ₹%(net)s.",
            {"fees": f"{fees:,.0f}", "pct": f"{fees_pct:.1f}", "net": f"{net:,.0f}"}))
    if annual is not None and annual > config["LOAN_APR_THRESHOLD"]:
        concerns.append(Concern("high" if annual > config["LOAN_APR_THRESHOLD"] * 3 else "medium",
            "Very high annual cost",
            "The approximate annualised cost is about %(annual)s%% per year – high compared with typical "
            "regulated lending (we flag anything above %(limit)s%%).",
            {"annual": f"{annual:,.0f}", "limit": f"{config['LOAN_APR_THRESHOLD']:.0f}"}))
    if cost < 0:
        concerns.append(Concern("medium", "Figures don't add up",
            "The repayment is less than the amount you receive. Re-check the figures with the lender in writing."))

    # Interest rate disclosure / consistency
    if data.interest_rate is None:
        concerns.append(Concern("medium", "Interest rate not disclosed",
            "Regulated lenders must tell you the interest rate and the all-in annual cost (APR) before you borrow."))
    elif days:
        stated_interest = data.amount * data.interest_rate / 100 * days / config["DAYS_PER_YEAR"]
        actual_extra = data.total_repayment - data.amount
        if actual_extra > max(stated_interest * config["LOAN_RATE_INCONSISTENCY_FACTOR"], stated_interest + 1):
            concerns.append(Concern("medium", "Stated rate doesn't match the figures",
                "A %(rate)s%% yearly rate would mean about ₹%(interest)s interest for %(days)s days, "
                "but you are asked to repay ₹%(extra)s more than the loan amount (plus ₹%(fees)s fees deducted).",
                {"rate": f"{data.interest_rate:g}", "interest": f"{stated_interest:,.0f}", "days": days,
                 "extra": f"{actual_extra:,.0f}", "fees": f"{fees:,.0f}"}))

    if data.advance_fee:
        concerns.append(Concern("high", "Fee requested before the loan is paid out",
            "Being asked to pay any fee before receiving the loan is a common sign of advance-fee fraud. Genuine lenders deduct charges from the disbursed amount."))

    for key in data.permissions:
        if key in PERMISSIONS:
            label, sev, detail = PERMISSIONS[key]
            concerns.append(Concern(sev, permission_title(label, sev), detail))

    for key in data.collection_terms:
        if key in COLLECTION_TERMS:
            label, sev, detail = COLLECTION_TERMS[key]
            concerns.append(Concern(sev, label, detail))
    if data.collection_text and THREAT_WORDS.search(data.collection_text):
        concerns.append(Concern("high", "Collection terms mention threats or contacting others",
            "The terms mention contacting your family/friends, public shaming or threats. Such practices are not acceptable recovery methods."))

    highs = sum(c.severity == "high" for c in concerns)
    meds = sum(c.severity == "medium" for c in concerns)
    if highs >= 2:
        level = SUMMARY_LEVELS[0]
    elif highs or meds >= 2:
        level = SUMMARY_LEVELS[1]
    elif meds:
        level = SUMMARY_LEVELS[2]
    else:
        level = SUMMARY_LEVELS[3]

    reminders = list(REMINDERS)
    return LoanResult(
        amount=round(data.amount, 2), net_received=round(net, 2), total_repayment=round(data.total_repayment, 2),
        total_cost=round(cost, 2), cost_pct=round(cost_pct, 2),
        annualised_pct=round(annual, 1) if annual is not None else None,
        daily_cost=round(daily, 2) if daily is not None else None,
        duration_days=days, fees_pct=round(fees_pct, 2), concerns=concerns,
        summary_level=level, reminders=reminders,
    )
