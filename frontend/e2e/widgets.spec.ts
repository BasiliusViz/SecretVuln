import { expect, test, type Page } from "@playwright/test";

import { Api, createUser, pageAs, uniq, type Entity, type Finding } from "./api";
import { t } from "./i18n";

let project: Entity;
let findings: Finding[];

test.beforeAll(async () => {
  const api = await Api.as();
  const created = await api.projectWithFindings("widgets");
  project = created.project;
  findings = created.findings;
  await api.dispose();
});

const widget = (page: Page, name: string) => page.getByRole("region", { name, exact: true });

const menu = async (page: Page, name: string, itemKey: string) => {
  await page.getByRole("button", { name: t("widgets.menu", { name }), exact: true }).click();
  await page.getByRole("menuitem", { name: t(itemKey), exact: true }).click();
};

test("настройка стандартного набора, конструктор, порядок и удаление", async ({ browser }) => {
  // свой пользователь: виджеты личные и не должны достаться другим тестам
  const { email, password } = createUser();
  const admin = await Api.as();
  await admin.grant(email, "Разработчик", project.id);
  await admin.dispose();
  const page = await pageAs(browser, email, password);
  await page.goto("/");

  await page.getByRole("button", { name: t("widgets.customize"), exact: true }).click();
  const open = widget(page, t("widgets.metrics.count"));
  await expect(open.locator(".stat-value")).toHaveText(String(findings.length));
  // закреплённые плитки и таблица никуда не делись
  await expect(page.getByRole("link", { name: t("dashboard.tiles.kev") })).toBeVisible();
  await expect(page.getByText(t("dashboard.tiles.aiAgreement"), { exact: true })).toBeVisible();
  await expect(page.getByText(t("dashboard.recent"), { exact: true })).toBeVisible();

  const name = uniq("w");
  await page.getByRole("button", { name: t("widgets.add"), exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(t("widgets.name")).fill(name);
  await dialog.getByLabel(t("widgets.groupBy")).selectOption("rule_id");
  await dialog.getByRole("combobox", { name: t("widgets.chart") }).selectOption("table");
  await expect(dialog.getByRole("group", { name: t("widgets.preview") }).locator("tbody tr").first()).toBeVisible();
  await dialog.getByRole("button", { name: t("common.save"), exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(widget(page, name).locator("tbody tr").first()).toBeVisible();

  // порядок и ширина переживают перезагрузку
  const names = () => page.locator(".widget-grid > section").evaluateAll((els) => els.map((e) => e.getAttribute("aria-label")));
  const before = await names();
  expect(before.at(-1)).toBe(name);
  await menu(page, name, "widgets.up");
  await expect.poll(async () => (await names()).at(-2)).toBe(name);
  await menu(page, name, "widgets.wider");
  await expect(widget(page, name)).toHaveClass(/widget-full/);
  await page.reload();
  await expect(widget(page, name)).toHaveClass(/widget-full/);
  expect((await names()).at(-2)).toBe(name);

  page.on("dialog", (d) => void d.accept());
  await menu(page, name, "widgets.delete");
  await expect(widget(page, name)).toHaveCount(0);
  await page.context().close();
});
