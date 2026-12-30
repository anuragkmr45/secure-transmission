import type { Page } from "@playwright/test";
import { expect } from "@playwright/test";
import { assertPageHealthy } from "../utils/ui";

export class ConsolePage {
  constructor(private readonly page: Page) {}

  async goto(path: string, heading: RegExp | string) {
    await this.page.goto(path);
    await assertPageHealthy(this.page, heading);
  }

  async expectNavVisible(label: string) {
    await expect(
      this.page.getByRole("link", { name: new RegExp(label, "i") }).first(),
    ).toBeVisible();
  }

  async expectNavHidden(label: string) {
    await expect(this.page.getByRole("link", { name: new RegExp(label, "i") }).first()).toHaveCount(
      0,
    );
  }
}
