export default {
  cars: [],
  card: null,
  status: "loading",
  cardStatus: "idle",
  selectionVersion: 0,

  async open() {
    this.selectionVersion += 1;
    this.cars = [];
    this.card = null;
    this.status = "loading";
    this.cardStatus = "idle";
    await removeValue("myCarsAuthSession");

    if (!(await SessionActions.current())) {
      this.status = "denied";
      return navigateTo("Login", {}, "SAME_WINDOW");
    }

    try {
      const auth = appsmith.store.auth;
      if (auth?.role === "owner") {
        const rows = await PG_OpenOwnerMyCars.run();
        const raw = rows?.[0]?.result;
        const result = typeof raw === "string" ? JSON.parse(raw) : raw;
        if (result?.ok !== true || !result.token || result.auth?.scopeType !== "investor") {
          this.status = "denied";
          return;
        }
        await storeValue("myCarsAuthSession", { token: result.token, auth: result.auth }, false);
      } else if (auth?.role === "investor" && auth.scopeType === "investor" && Number(auth.scopeId) > 0) {
        await storeValue("myCarsAuthSession", { token: appsmith.store.authSession.token, auth }, false);
      } else {
        this.status = "denied";
        return;
      }

      const rows = await PG_GetInvestorCarsReport.run();
      if (!Array.isArray(rows)) throw new Error("Список машин недоступен");
      this.cars = rows;
      this.status = rows.length ? "ready" : "empty";
      if (rows.length) await this.select(rows[0].id);
    } catch (error) {
      this.status = "error";
    }
  },

  async select(rawId) {
    const carId = Number(rawId);
    if (this.status !== "ready" || !Number.isSafeInteger(carId) || carId < 1 ||
        !this.cars.some(car => Number(car.id) === carId)) return;

    this.card = null;
    this.cardStatus = "loading";
    const version = ++this.selectionVersion;

    try {
      const rows = await PG_GetCarCard.run({ carId });
      if (version !== this.selectionVersion) return;
      this.card = rows?.[0] ?? null;
      this.cardStatus = this.card ? "ready" : "empty";
    } catch (error) {
      if (version === this.selectionVersion) this.cardStatus = "error";
    }
  }
};
