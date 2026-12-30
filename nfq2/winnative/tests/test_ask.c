// the list of the questions about programs (ask.h)
#include <stdio.h>
#include "../ask.h"
static int bad;
#define CHECK(x) do { if (!(x)) { bad++; printf("FAILED line %d: %s\n", __LINE__, #x); } } while (0)

static ask_conn conn(int n)
{
	ask_conn c;
	uint8_t a[4] = { 10, 0, 0, 1 }, b[4] = { 1, 1, 1, (uint8_t)n };
	ask_conn_set(&c, 0, 6, a, b, (uint16_t)(1000 + n), 443, 4);
	return c;
}

int main(void)
{
	static ask_list l;
	unsigned ms, n;
	ask_conn c1 = conn(1), c2 = conn(2), c3 = conn(3);

	// answered in time
	int i = ask_put(&l, &c1, 4, 0, 100);
	CHECK(i >= 0 && ask_next(&l, 100) == i && ask_next(&l, 100) == -1);
	ask_answer(&l, i, strdup("a.exe"), 101);
	char *s = ask_take(&l, i);
	CHECK(s && !strcmp(s, "a.exe") && l.a[i].state == ASK_FREE && !l.left && !ask_told(&l, &ms, &n));
	free(s);

	// too late: the connection finds it afterwards, another one does not
	i = ask_put(&l, &c1, 4, 0, 1000);
	CHECK(ask_next(&l, 1000) == i);
	ask_leave(&l, i, true, 1);
	CHECK(l.late && l.left == 1 && ask_find(&l, &c1) == -1 && !ask_told(&l, &ms, &n));
	ask_answer(&l, i, strdup("b.exe"), 4700);
	CHECK(l.late && ask_find(&l, &c2) == -1 && ask_find(&l, &c1) == i);
	s = ask_take(&l, i);
	CHECK(s && !strcmp(s, "b.exe") && !l.left && ask_find(&l, &c1) == -1);
	free(s);
	CHECK(ask_told(&l, &ms, &n) && ms == 3700 && n == 1 && !ask_told(&l, &ms, &n));

	// an older name was enough: the answer is dropped, asked already or not
	i = ask_put(&l, &c1, 4, 0, 5000);
	CHECK(ask_next(&l, 5000) == i);
	ask_leave(&l, i, false, 1);
	CHECK(!l.left && l.a[i].dead);
	ask_answer(&l, i, strdup("c.exe"), 5500);
	CHECK(l.a[i].state == ASK_FREE && ask_told(&l, &ms, &n) && ms == 500);
	i = ask_put(&l, &c1, 4, 0, 5000);
	ask_leave(&l, i, false, 1);
	CHECK(l.a[i].state == ASK_FREE && ask_next(&l, 5600) == -1);

	// waits begin again with a quick answer, also when it stood in the queue for long
	i = ask_put(&l, &c1, 4, 0, 5000);
	CHECK(l.late && ask_next(&l, 5700) == i);
	ask_answer(&l, i, strdup("q.exe"), 5701);
	CHECK(!l.late);
	free(ask_take(&l, i));

	// Windows knows no name: nothing is kept for the connection
	l.late = false;
	i = ask_put(&l, &c2, 0, 0, 6000);
	ask_next(&l, 6000);
	ask_leave(&l, i, true, 1);
	ask_answer(&l, i, NULL, 6200);
	CHECK(!l.left && l.a[i].state == ASK_FREE);

	// the same addresses and ports anew: the old answer is not for it
	i = ask_put(&l, &c3, 4, 0, 7000);
	ask_next(&l, 7000);
	ask_leave(&l, i, true, 1);
	int k = ask_put(&l, &c3, 8, 0, 7100);
	CHECK(k >= 0 && k != i && !l.left);
	ask_answer(&l, i, strdup("old.exe"), 7200);
	CHECK(ask_find(&l, &c3) == -1 && l.a[i].state == ASK_FREE);
	CHECK(ask_next(&l, 7200) == k);
	ask_answer(&l, k, strdup("new.exe"), 7201);
	free(ask_take(&l, k));

	// a long wait for an unknown program: not again until Windows has been quick for long
	ask_list f = { 0 };
	CHECK(ask_limit(&f, true, 50) == ASK_FILTER_MS && ask_limit(&f, false, 50) == ASK_MS);
	i = ask_put(&f, &c1, 4, 0, 1000);
	ask_next(&f, 1000);
	ask_leave(&f, i, true, 1250);
	ask_answer(&f, i, strdup("a.exe"), 3000);
	free(ask_take(&f, i));
	i = ask_put(&f, &c2, 4, 0, 4000);
	ask_next(&f, 4000);
	ask_answer(&f, i, strdup("a.exe"), 4001);
	free(ask_take(&f, i));
	CHECK(!f.late && ask_limit(&f, true, 4001) == ASK_MS && ask_limit(&f, true, 1250 + ASK_CALM_MS - 1) == ASK_MS);
	CHECK(ask_limit(&f, true, 1250 + ASK_CALM_MS) == ASK_FILTER_MS);
	ask_slow(&f, 5000);
	CHECK(f.late && ask_limit(&f, true, 1250 + ASK_CALM_MS) == ASK_MS);

	// oldest first; a full list says no; answers nobody took are forgotten
	for (int m = 0; m < ASKS; m++) { ask_conn c = conn(10 + m); CHECK((k = ask_put(&l, &c, 4, 0, (uint64_t)(8000 + m))) >= 0); ask_leave(&l, k, true, 1); }
	CHECK(ask_put(&l, &c1, 4, 0, 8100) == -1 && l.left == ASKS);
	for (int m = 0; m < ASKS; m++) { ask_conn c = conn(10 + m); k = ask_next(&l, 8900); CHECK(k >= 0 && ask_same(&l.a[k].conn, &c)); ask_answer(&l, k, strdup("d.exe"), 9000); }
	CHECK(ask_put(&l, &c1, 4, 0, 9000 + ASK_KEEP_MS) == -1);
	CHECK((k = ask_put(&l, &c1, 4, 0, 9001 + ASK_KEEP_MS)) >= 0 && !l.left);
	ask_leave(&l, k, false, 1);
	printf(bad ? "ask: %d FAILED\n" : "ask: ok\n", bad);
	return bad != 0;
}
