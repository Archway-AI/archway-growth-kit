// Zero-host checkout attribution pixel (starter-vip-discount)
analytics.subscribe("checkout_completed", (event) => {
  const orderId = event?.data?.checkout?.order?.id ?? null;
  if (orderId) {
    void orderId;
  }
});
