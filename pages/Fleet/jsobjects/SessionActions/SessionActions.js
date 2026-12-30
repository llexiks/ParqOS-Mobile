export default {
  busy: false,
  role: null,
  summary: null,
  refreshing: false,

  payload(rows) {
    const value = rows?.[0]?.session;
    return typeof value === 'string' ? JSON.parse(value) : value;
  },

  route(auth) {
    if (!auth) return null;
    return Number(auth.fleetId) > 0 && ['owner', 'manager'].includes(auth.role) ? 'Fleet' : null;
  },

  async open() {
    this.role = null;
    this.summary = null;
    const token = appsmith.store.authSession?.token;
    await removeValue('auth');
    if (token) {
      try {
        const result = this.payload(await getCurrentSession.run());
        if (result?.ok === true && this.route(result.auth) === 'Fleet' &&
            Date.parse(result.expiresAt) > Date.now() &&
            appsmith.store.authSession?.token === token) {
          await storeValue('auth', result.auth, false);
          this.role = result.auth.role;
          return this.refresh();
        }
        if (appsmith.store.authSession?.token !== token) return false;
        await removeValue('authSession');
      } catch (e) {
        showAlert('Не удалось проверить сессию. Повторите вход.', 'error');
      }
    }
    return navigateTo('Login', {}, 'SAME_WINDOW');
  },

  async refresh() {
    if (this.refreshing || this.busy || !this.role) return false;
    const token = appsmith.store.authSession?.token;
    const auth = appsmith.store.auth;
    if (!token || !auth || auth.role !== this.role) {
      this.summary = null;
      this.role = null;
      return navigateTo('Login', {}, 'SAME_WINDOW');
    }
    const current = () => !this.busy && this.role === auth.role &&
      appsmith.store.authSession?.token === token && appsmith.store.auth?.fleetId === auth.fleetId;
    this.refreshing = true;
    try {
      const row = (await PG_FleetDashboard.run())?.[0];
      if (!current()) return false;
      if (!row || row.role !== auth.role || String(row.fleet_id) !== String(auth.fleetId)) {
        this.summary = null;
        this.role = null;
        return navigateTo('Login', {}, 'SAME_WINDOW');
      }
      const data = { ...row, person: auth.fullName || auth.login || '' };
      if (row.dues_available === true) {
        try {
          const totals = (await PG_FleetDues.run())?.[0];
          if (totals?.ready === true && totals.business_day === row.business_day) {
            data.due = totals.due;
            data.late = totals.late;
            data.unknown = totals.unknown_rates;
            if (row.prior_rent != null) {
              data.yesterday = row.prior_rent;
            } else if (row.yesterday_available === true && current()) {
              try {
                const previous = (await PG_FleetYesterday.run())?.[0];
                if (previous?.business_day === row.business_day) data.yesterday = previous.rent;
              } catch (e) {
                data.yesterday = null;
              }
            }
          }
        } catch (e) {
          // No fallback to previous sums if the plan cannot be read.
          data.dues_available = false;
        }
      }
      if (!current()) return false;
      this.summary = data;
      return true;
    } catch (e) {
      if (current()) this.summary = { unavailable: true };
      return false;
    } finally {
      this.refreshing = false;
    }
  },

  async logout() {
    if (this.busy) return false;
    this.busy = true;
    try {
      if (appsmith.store.authSession?.token) {
        const result = this.payload(await revokeSession.run());
        if (result?.ok !== true) throw new Error('SESSION_REVOKE_FAILED');
      }
      this.role = null;
      this.summary = null;
      await postWindowMessage({kind:'parqos-mobile',operation:'forget'},
        'window','https://mb.parqos.pro').catch(() => false);
      await clearStore();
      await Promise.allSettled([PG_FleetDashboard.clear(), PG_FleetDues.clear(), PG_FleetYesterday.clear()]);
      await getCurrentSession.clear();
      await revokeSession.clear();
    } catch (e) {
      // Не объявляем серверный logout успешным, если запрос отзыва не подтверждён.
      showAlert('Не удалось завершить выход. Повторите попытку.', 'error');
      return false;
    } finally { this.busy = false; }
    return navigateTo('Login', {}, 'SAME_WINDOW');
  }
};
