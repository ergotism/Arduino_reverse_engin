; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: hand-written fixture: peripheral modes computed at runtime
; Target: ATMEGA328P (avr5)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 00 00 00 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 00 00 00 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 00 00 00 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 00 00 00 00  ; Vector 0x000C: PCINT0
    jmp ISR_INT0  ; 0x0010: 00 00 00 00  ; Vector 0x0010: PCINT1
    jmp ISR_INT0  ; 0x0014: 00 00 00 00  ; Vector 0x0014: PCINT2
    jmp ISR_INT0  ; 0x0018: 00 00 00 00  ; Vector 0x0018: WDT
    jmp ISR_INT0  ; 0x001C: 00 00 00 00  ; Vector 0x001C: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0020: 00 00 00 00  ; Vector 0x0020: TIMER2_COMPB
    jmp ISR_INT0  ; 0x0024: 00 00 00 00  ; Vector 0x0024: TIMER2_OVF
    jmp ISR_INT0  ; 0x0028: 00 00 00 00  ; Vector 0x0028: TIMER1_CAPT
    jmp ISR_INT0  ; 0x002C: 00 00 00 00  ; Vector 0x002C: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0030: 00 00 00 00  ; Vector 0x0030: TIMER1_COMPB
    jmp ISR_INT0  ; 0x0034: 00 00 00 00  ; Vector 0x0034: TIMER1_OVF
    jmp ISR_INT0  ; 0x0038: 00 00 00 00  ; Vector 0x0038: TIMER0_COMPA
    jmp ISR_INT0  ; 0x003C: 00 00 00 00  ; Vector 0x003C: TIMER0_COMPB
    jmp ISR_INT0  ; 0x0040: 00 00 00 00  ; Vector 0x0040: TIMER0_OVF
    jmp ISR_INT0  ; 0x0044: 00 00 00 00  ; Vector 0x0044: SPI_STC
    jmp ISR_INT0  ; 0x0048: 00 00 00 00  ; Vector 0x0048: USART_RX
    jmp ISR_INT0  ; 0x004C: 00 00 00 00  ; Vector 0x004C: USART_UDRE
    jmp ISR_INT0  ; 0x0050: 00 00 00 00  ; Vector 0x0050: USART_TX
    jmp ISR_INT0  ; 0x0054: 00 00 00 00  ; Vector 0x0054: ADC
    jmp ISR_INT0  ; 0x0058: 00 00 00 00  ; Vector 0x0058: EE_READY
    jmp ISR_INT0  ; 0x005C: 00 00 00 00  ; Vector 0x005C: ANALOG_COMP
    jmp ISR_INT0  ; 0x0060: 00 00 00 00  ; Vector 0x0060: TWI
    jmp ISR_INT0  ; 0x0064: 00 00 00 00  ; Vector 0x0064: SPM_READY

reset_handler:
    eor r1, r1  ; 0x0068: 00 00
    out 0x3f, r1  ; 0x006A: 00 00
    ldi r28, 0xFF  ; 0x006C: 00 00
    ldi r29, 0x08  ; 0x006E: 00 00
    out 0x3e, r29  ; 0x0070: 00 00
    out 0x3d, r28  ; 0x0072: 00 00
    call main  ; 0x0074: 00 00 00 00
    rjmp here  ; 0x0078: 00 00

here:
    rjmp here  ; 0x007A: 00 00

main:
    ldi r24, 0xA3  ; 0x007C: 00 00
    sts 0x0044, r24  ; 0x007E: 00 00 00 00
    ldi r24, 0x20  ; 0x0082: 00 00
    sts 0x006B, r24  ; 0x0084: 00 00 00 00
    ldi r24, 0x01  ; 0x0088: 00 00
    sts 0x0068, r24  ; 0x008A: 00 00 00 00
    sbi 0x2C, 6  ; 0x008E: 00 00
    sbi 0x2C, 4  ; 0x0090: 00 00
    lds r24, 0x0100  ; 0x0092: 00 00 00 00
    sts 0x00C1, r24  ; 0x0096: 00 00 00 00
    lds r24, 0x0100  ; 0x009A: 00 00 00 00
    out 0x2C, r24  ; 0x009E: 00 00
    lds r24, 0x0100  ; 0x00A0: 00 00 00 00
    sts 0x00BC, r24  ; 0x00A4: 00 00 00 00
    lds r24, 0x0100  ; 0x00A8: 00 00 00 00
    out 0x1D, r24  ; 0x00AC: 00 00
    lds r24, 0x0100  ; 0x00AE: 00 00 00 00
    sts 0x00B0, r24  ; 0x00B2: 00 00 00 00
    lds r24, 0x0100  ; 0x00B6: 00 00 00 00
    sts 0x006B, r24  ; 0x00BA: 00 00 00 00
    lds r24, 0x0100  ; 0x00BE: 00 00 00 00
    sts 0x007C, r24  ; 0x00C2: 00 00 00 00
    ldi r24, 0x40  ; 0x00C6: 00 00
    sts 0x007A, r24  ; 0x00C8: 00 00 00 00
    ret  ; 0x00CC: 00 00

ISR_INT0:
    reti  ; 0x00CE: 00 00
