<?php declare(strict_types=1);

namespace Tests\Resources;


enum Role: string
{
	case Admin = 'admin';
	case Editor = 'editor';
	case Reader = 'reader';
}
