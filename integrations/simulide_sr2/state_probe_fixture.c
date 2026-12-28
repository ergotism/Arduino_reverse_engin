/* Independent AVR-GCC 328P state-observation control, not reconstructed code.
 * Exact ELF symbols provide the SRAM addresses. PB0 toggles for an active VCD.
 */
#include <avr/io.h>
#include <stdint.h>

volatile uint8_t virtual_r[32];
volatile uint8_t virtual_sr;
volatile uint16_t virtual_sp;

__attribute__((noinline, used)) void state_checkpoint(void) {
    PORTB ^= _BV(PB0);
    __asm__ __volatile__("" ::: "memory");
}

int main(void) {
    DDRB |= _BV(DDB0);
    virtual_r[0] = 0x26;
    virtual_r[31] = 0xa7;
    virtual_sr = 0x35;
    virtual_sp = 0x0347;
    for (;;) {
        state_checkpoint();
        for (volatile uint8_t pause = 0; pause < 80; ++pause) { }
    }
}
