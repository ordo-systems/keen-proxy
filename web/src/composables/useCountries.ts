// Country labels and catalog bound to the active UI locale.
import { computed } from 'vue'
import { locale } from '../i18n'
import { createRegionNames, formatCountryName, listCountries } from '../utils/countries'

const names = computed(() => createRegionNames(locale.value))

// Localize a country code, keeping the uppercase label when Intl has no name.
export function countryName(cc: string): string {
  return formatCountryName(cc, names.value)
}

// Enumerate two-letter region codes recognized by Intl.DisplayNames in the active locale.
export const countries = computed(() => listCountries(locale.value, names.value))
