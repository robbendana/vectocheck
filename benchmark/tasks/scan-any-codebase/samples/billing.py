import logging
from decimal import Decimal

log = logging.getLogger(__name__)
MAX_REFUND_CENTS = 50000
TAX_RATE_PERCENT = 8

def order_total(subtotal, shipping, discount_percent):
    discounted = subtotal * (100 - discount_percent) / 100
    tax = discounted * TAX_RATE_PERCENT / 100
    return discounted + tax + shipping

def refund(order, amount_cents, user):
    if user.role != "support":
        raise PermissionError("no")
    if amount_cents > MAX_REFUND_CENTS:
        raise ValueError("too large")
    payments.refund(order.id, amount_cents)
    log.info("refunded")

def render_receipt(order):
    return "Thanks for your order " + order.name
