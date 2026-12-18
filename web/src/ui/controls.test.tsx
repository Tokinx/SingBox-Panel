import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { AutoComplete } from './controls'
import { Modal } from './dialogs'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

it('keeps group suggestions closed on mount and dismisses them only outside the input and list', async () => {
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  })
  render(
    <Modal open title="新增节点">
      <AutoComplete options={[{ value: 'A' }]} />
    </Modal>,
  )
  const input = screen.getByRole('combobox')
  expect(document.activeElement).toBe(input)
  expect(input.getAttribute('aria-expanded')).toBe('false')

  fireEvent.click(input)
  await screen.findByRole('listbox')
  fireEvent.keyDown(input, { key: 'Escape' })
  expect(input.getAttribute('aria-expanded')).toBe('false')
  fireEvent.click(input)
  await screen.findByRole('listbox')

  // Radix registers its document pointer listener on the next task.
  await new Promise((resolve) => setTimeout(resolve, 0))
  const click = (target: HTMLElement) => {
    fireEvent(target, new MouseEvent('pointerdown', { bubbles: true, button: 0 }))
    fireEvent.click(target)
  }
  click(input)
  expect(input.getAttribute('aria-expanded')).toBe('true')
  click(screen.getByText('新增节点'))
  await waitFor(() => expect(input.getAttribute('aria-expanded')).toBe('false'))
})
