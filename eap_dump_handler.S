/*
 * Temporary replacement for the hw.fcram.eap_layout sysctl handler.
 *
 * The caller patches each marker displacement after copying this code to the
 * 10.60 kernel's original handler address.  Running through sysctl keeps the
 * VSC DRAM read in a normal syscall thread, where its wait path may sleep.
 */
	.text
	.p2align 4
	.globl eap_dump_handler_start
	.globl eap_dump_handler_end
	.type eap_dump_handler_start,@function
eap_dump_handler_start:
	pushq	%rbx
	pushq	%r12
	pushq	%r13
	pushq	%r14
	pushq	%r15
	subq	$8, %rsp
	movq	%rdi, %r12             /* oidp */
	movq	%rcx, %r13             /* sysctl_req */
	movl	%edx, %r14d            /* FCRAM byte address from oid_arg2 */

	movl	$0x10000, %edi
	.byte	0x48, 0x8d, 0x35       /* lea malloc_type(%rip), %rsi */
	.long	0x55555555
	movl	$0x102, %edx            /* M_WAITOK | M_ZERO */
	.byte	0xe8                    /* call malloc */
	.long	0x11111111
	movq	%rax, %rbx
	movl	%r14d, %edi
	movl	$0x10000, %esi
	movq	%rbx, %rdx
	.byte	0xe8                    /* call vsc_read_dram */
	.long	0x22222222
	movl	%eax, %r15d
	testl	%eax, %eax
	jnz	.Lfree

	movq	%r12, %rdi
	movq	%rbx, %rsi
	movl	$0x10000, %edx
	movq	%r13, %rcx
	.byte	0xe8                    /* call sysctl_handle_opaque */
	.long	0x33333333
	movl	%eax, %r15d
.Lfree:
	movq	%rbx, %rdi
	.byte	0x48, 0x8d, 0x35       /* lea malloc_type(%rip), %rsi */
	.long	0x66666666
	.byte	0xe8                    /* call free */
	.long	0x44444444
	movl	%r15d, %eax
	addq	$8, %rsp
	popq	%r15
	popq	%r14
	popq	%r13
	popq	%r12
	popq	%rbx
	ret

eap_dump_handler_end:
	.size eap_dump_handler_start, eap_dump_handler_end-eap_dump_handler_start
